use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};
use uuid::Uuid;

use pumpkin_util::text::TextComponent;

/// Actions that can be dispatched to an active player's connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayerAction {
    /// Request connecting the player to a target backend server in-proxy
    Connect { server_name: String },
    /// Send a system chat message to the player
    Message(TextComponent),
    /// Disconnect/kick the player with a reason
    Disconnect(String),
    /// Send a 1.20.5+ player on to another server with a transfer
    Transfer { host: String, port: u16 },
    /// Send a custom plugin message / payload to the player
    PluginMessage { channel: String, data: Vec<u8> },
    /// Send a plugin message to the backend the player is on
    ServerPluginMessage { channel: String, data: Vec<u8> },
}

/// Actions a player's connection holds before senders that cannot wait start dropping theirs
pub const ACTION_QUEUE: usize = 1024;

/// Queues an action the proxy must not lose. If the queue is full, it waits for room on its own
/// task rather than holding up the caller.
pub fn send_reliably(tx: &mpsc::Sender<PlayerAction>, action: PlayerAction) {
    if let Err(mpsc::error::TrySendError::Full(action)) = tx.try_send(action) {
        let tx = tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(action).await;
        });
    }
}

/// Queues a plugin's kick or switch for the player. With the queue full, only one of them per
/// player waits for room and later ones are refused, so a plugin cannot pile up waiting tasks.
/// Returns false if the action was refused or the player's connection is gone.
pub fn send_from_plugin(session: &PlayerSession, action: PlayerAction) -> bool {
    match session.action_tx.try_send(action) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
        Err(mpsc::error::TrySendError::Full(action)) => {
            if session.plugin_waiting.swap(true, Ordering::AcqRel) {
                return false;
            }
            let tx = session.action_tx.clone();
            let waiting = session.plugin_waiting.clone();
            tokio::spawn(async move {
                let _ = tx.send(action).await;
                waiting.store(false, Ordering::Release);
            });
            true
        }
    }
}

/// Represents an active connected player session on the proxy
#[derive(Clone)]
pub struct PlayerSession {
    pub username: String,
    pub uuid: Uuid,
    pub current_server: String,
    pub action_tx: mpsc::Sender<PlayerAction>,
    pub client_ip: String,
    pub client_port: u16,
    pub protocol_version: u32,
    /// Language reported by the client, e.g. `en_us`
    pub locale: Option<String>,
    /// Language set by a plugin, which wins over the client's
    pub locale_override: Option<String>,
    /// Brand the client reported, e.g. `vanilla` or `fabric`
    pub client_brand: Option<String>,
    /// View distance the client asked for, in chunks
    pub view_distance: Option<u8>,
    /// When the player logged in to the proxy
    pub joined: std::time::Instant,
    /// Set while a plugin's kick or switch waits for room in the action queue
    pub plugin_waiting: Arc<AtomicBool>,
}

impl PlayerSession {
    pub fn effective_locale(&self) -> Option<&str> {
        self.locale_override.as_deref().or(self.locale.as_deref())
    }
}

/// Thread-safe registry of connected player sessions
pub struct SessionManager {
    sessions: RwLock<HashMap<String, PlayerSession>>,
    // Accounts between passing the duplicate check and registering their session
    logging_in: Mutex<Vec<(String, Uuid)>>,
    // Woken whenever a login or session lets go of its account
    released: Notify,
    completed: crate::telemetry::CompletedSessions,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            logging_in: Mutex::new(Vec::new()),
            released: Notify::new(),
            completed: Default::default(),
        }
    }

    /// Sessions that ended since the last telemetry heartbeat
    pub fn completed_sessions(&self) -> &crate::telemetry::CompletedSessions {
        &self.completed
    }

    /// Holds the account for a login in progress, unless it is already online or logging in
    /// elsewhere. Released when the returned guard drops.
    pub fn try_begin_login(self: &Arc<Self>, username: &str, uuid: Uuid) -> Option<LoginGuard> {
        let key = username.to_ascii_lowercase();
        let sessions = self.sessions.read().ok()?;
        let mut logging_in = self.logging_in.lock().ok()?;
        if sessions.contains_key(&key)
            || sessions.values().any(|s| s.uuid == uuid)
            || logging_in.iter().any(|(k, u)| *k == key || *u == uuid)
        {
            return None;
        }
        logging_in.push((key.clone(), uuid));
        Some(LoginGuard {
            manager: Arc::clone(self),
            key,
            uuid,
        })
    }

    /// Disconnects the online session of this account, if there is one, with a reason in its
    /// player's language. A session still logging in is left alone.
    pub fn kick_online(
        &self,
        username: &str,
        uuid: Uuid,
        reason: impl Fn(Option<&str>) -> String,
    ) -> bool {
        let key = username.to_ascii_lowercase();
        let Ok(sessions) = self.sessions.read() else {
            return false;
        };
        let Some(session) = sessions
            .get(&key)
            .or_else(|| sessions.values().find(|s| s.uuid == uuid))
        else {
            return false;
        };
        send_reliably(
            &session.action_tx,
            PlayerAction::Disconnect(reason(session.effective_locale())),
        );
        true
    }

    /// Like `try_begin_login`, but waits up to `wait` for the account's sessions to end
    pub async fn begin_login_when_free(
        self: &Arc<Self>,
        username: &str,
        uuid: Uuid,
        wait: Duration,
    ) -> Option<LoginGuard> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            // Created before the check, so a session ending in between still wakes it
            let released = self.released.notified();
            if let Some(guard) = self.try_begin_login(username, uuid) {
                return Some(guard);
            }
            tokio::time::timeout_at(deadline, released).await.ok()?;
        }
    }

    /// Registers the session unless the username or UUID is already online.
    /// The returned guard unregisters it when the connection ends.
    pub fn try_register(self: &Arc<Self>, session: PlayerSession) -> Option<SessionGuard> {
        let mut lock = self.sessions.write().ok()?;
        let key = session.username.to_ascii_lowercase();
        if lock.contains_key(&key) || lock.values().any(|s| s.uuid == session.uuid) {
            return None;
        }
        let guard = SessionGuard {
            manager: Arc::clone(self),
            key: key.clone(),
            uuid: session.uuid,
        };
        lock.insert(key, session);
        Some(guard)
    }

    /// Updates the current server for an active session
    pub fn update_server(&self, username: &str, new_server: &str) {
        if let Ok(mut lock) = self.sessions.write()
            && let Some(session) = lock.get_mut(&username.to_ascii_lowercase())
        {
            session.current_server = new_server.to_string();
        }
    }

    pub fn update_client_information(&self, username: &str, locale: &str, view_distance: u8) {
        if let Ok(mut lock) = self.sessions.write()
            && let Some(session) = lock.get_mut(&username.to_ascii_lowercase())
        {
            session.locale = Some(locale.to_ascii_lowercase());
            session.view_distance = Some(view_distance);
        }
    }

    pub fn update_client_brand(&self, username: &str, brand: String) {
        if let Ok(mut lock) = self.sessions.write()
            && let Some(session) = lock.get_mut(&username.to_ascii_lowercase())
        {
            session.client_brand = Some(brand);
        }
    }

    pub fn locale(&self, username: &str) -> Option<String> {
        self.get_session(username)
            .and_then(|s| s.effective_locale().map(str::to_string))
    }

    pub fn locale_by_uuid(&self, uuid: Uuid) -> Option<String> {
        let lock = self.sessions.read().ok()?;
        let session = lock.values().find(|s| s.uuid == uuid)?;
        session.effective_locale().map(str::to_string)
    }

    pub fn set_locale_override(&self, uuid: Uuid, locale: Option<&str>) -> bool {
        let Ok(mut lock) = self.sessions.write() else {
            return false;
        };
        match lock.values_mut().find(|s| s.uuid == uuid) {
            Some(session) => {
                session.locale_override = locale.map(|l| l.to_ascii_lowercase().replace('-', "_"));
                true
            }
            None => false,
        }
    }

    /// Looks up an active session by username (case-insensitive)
    pub fn get_session(&self, username: &str) -> Option<PlayerSession> {
        if let Ok(lock) = self.sessions.read() {
            lock.get(&username.to_ascii_lowercase()).cloned()
        } else {
            None
        }
    }

    /// Returns a list of all active sessions
    pub fn list_sessions(&self) -> Vec<PlayerSession> {
        if let Ok(lock) = self.sessions.read() {
            lock.values().cloned().collect()
        } else {
            Vec::new()
        }
    }

    /// Returns the number of currently registered sessions
    pub fn count(&self) -> usize {
        if let Ok(lock) = self.sessions.read() {
            lock.len()
        } else {
            0
        }
    }
}

pub struct LoginGuard {
    manager: Arc<SessionManager>,
    key: String,
    uuid: Uuid,
}

impl Drop for LoginGuard {
    fn drop(&mut self) {
        if let Ok(mut lock) = self.manager.logging_in.lock() {
            lock.retain(|(k, u)| !(*k == self.key && *u == self.uuid));
        }
        self.manager.released.notify_waiters();
    }
}

pub struct SessionGuard {
    manager: Arc<SessionManager>,
    key: String,
    uuid: Uuid,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Ok(mut lock) = self.manager.sessions.write()
            && lock.get(&self.key).is_some_and(|s| s.uuid == self.uuid)
            && let Some(session) = lock.remove(&self.key)
        {
            self.manager.completed.record(&session);
        }
        self.manager.released.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_try_register_rejects_duplicates_until_guard_drops() {
        let manager = Arc::new(SessionManager::new());
        let session = |name: &str, uuid: u128| {
            let (tx, _rx) = mpsc::channel(1);
            PlayerSession {
                username: name.to_string(),
                uuid: Uuid::from_u128(uuid),
                current_server: "lobby".to_string(),
                action_tx: tx,
                client_ip: "127.0.0.1".to_string(),
                client_port: 0,
                protocol_version: 769,
                locale: None,
                locale_override: None,
                client_brand: None,
                view_distance: None,
                joined: std::time::Instant::now(),
                plugin_waiting: Default::default(),
            }
        };

        let guard = manager.try_register(session("Steve", 1)).unwrap();
        assert!(manager.try_register(session("steve", 2)).is_none());
        assert!(manager.try_register(session("Alex", 1)).is_none());
        assert_eq!(manager.count(), 1);

        drop(guard);
        assert_eq!(manager.count(), 0);
        assert!(manager.try_register(session("STEVE", 2)).is_some());
    }

    #[tokio::test]
    async fn test_kicked_session_frees_the_account_for_the_new_login() {
        let manager = Arc::new(SessionManager::new());
        let uuid = Uuid::from_u128(1);
        let (tx, mut rx) = mpsc::channel(1);
        // The old connection holds its login guard until it ends, like a real one
        let login = manager.try_begin_login("Steve", uuid).unwrap();
        let registered = manager
            .try_register(PlayerSession {
                username: "Steve".to_string(),
                uuid,
                current_server: "lobby".to_string(),
                action_tx: tx,
                client_ip: "127.0.0.1".to_string(),
                client_port: 0,
                protocol_version: 769,
                locale: Some("tr_tr".to_string()),
                locale_override: None,
                client_brand: None,
                view_distance: None,
                joined: std::time::Instant::now(),
                plugin_waiting: Default::default(),
            })
            .unwrap();
        let old = tokio::spawn(async move {
            let action = rx.recv().await;
            drop(registered);
            tokio::task::yield_now().await;
            drop(login);
            action
        });

        assert!(manager.try_begin_login("Steve", uuid).is_none());
        assert!(manager.kick_online("steve", uuid, |locale| format!("bye {locale:?}")));
        let guard = manager
            .begin_login_when_free("Steve", uuid, Duration::from_secs(5))
            .await;
        assert!(guard.is_some());
        assert_eq!(
            old.await.unwrap(),
            Some(PlayerAction::Disconnect("bye Some(\"tr_tr\")".to_string()))
        );
        assert!(!manager.kick_online("Steve", uuid, |_| String::new()));
    }
}
