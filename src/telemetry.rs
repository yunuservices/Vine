use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use ed25519_dalek::{Signature, Verifier};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tokio::task::JoinSet;

use crate::config::Config;
use crate::plugin::PluginManager;
use crate::session::{PlayerSession, SessionManager};

/// Most online players listed in one heartbeat
pub const MAX_TELEMETRY_PLAYERS: usize = 500;

/// Most ended sessions kept between two heartbeats
pub const MAX_COMPLETED_SESSIONS_PER_HEARTBEAT: usize = 1000;

/// Most backends listed in one heartbeat
pub const MAX_TELEMETRY_BACKENDS: usize = 64;

/// How long a backend gets to accept the TCP connection that checks it is up
const BACKEND_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Filename used to persist the telemetry identity key across restarts.
pub const IDENTITY_KEY_PATH: &str = ".vine/identity.key";

const LEGACY_IDENTITY_KEY_PATHS: &[&str] = &[
    ".pumpkin/identity.key",
    "telemetry_key.bin",
    "data/.pumpkin/identity.key",
    "data/.vine/identity.key",
    "data/telemetry_key.bin",
];

/// HTTP header name for the Ed25519 public key in lowercase hex format.
pub const HEADER_PUBLIC_KEY: &str = "X-Telemetry-Public-Key";

/// HTTP header name for the Ed25519 signature in lowercase hex format.
pub const HEADER_SIGNATURE: &str = "X-Telemetry-Signature";

/// HTTP header name for the request timestamp in Unix seconds.
pub const HEADER_TIMESTAMP: &str = "X-Telemetry-Timestamp";

/// Maximum allowable clock drift between telemetry client and server (300 seconds / 5 minutes).
#[cfg(test)]
pub const MAX_CLOCK_DRIFT_SECS: u64 = 300;

/// Information about an active plugin on the proxy / server.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PluginInfo {
    /// The name of the plugin.
    pub name: String,
    /// The version of the plugin.
    pub version: String,
    /// The language the plugin was written in, when known
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

/// A backend this proxy sends players to
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProxyBackendTelemetryInfo {
    /// Its name in `[servers]`
    pub name: String,
    /// Its telemetry public key, so the service can tie it to this proxy
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_public_key: Option<String>,
    /// Whether players join it first
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_default: Option<bool>,
    /// Whether it accepted a TCP connection
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_online: Option<bool>,
    /// Players on it right now
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online_players: Option<i32>,
}

/// The edition a player's client is
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PlayerEdition {
    Java,
    Bedrock,
}

/// One player session, without anything that identifies the player
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PlayerTelemetryInfo {
    /// The player's UUID hashed with a salt only this proxy knows
    pub id: String,
    pub edition: PlayerEdition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_distance: Option<u8>,
    /// Unix seconds the session started
    pub joined_at: u64,
    /// Unix seconds the session ended; none while the player is online
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_at: Option<u64>,
}

/// What is sent when the proxy stops
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ShutdownPayload {
    pub reason: String,
    /// Sessions not reported yet, including those the shutdown ends
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub players: Vec<PlayerTelemetryInfo>,
}

/// An ended session, kept with its UUID until a heartbeat reports it
#[derive(Clone, Debug)]
pub struct CompletedSession {
    uuid: uuid::Uuid,
    edition: PlayerEdition,
    client_brand: Option<String>,
    locale: Option<String>,
    view_distance: Option<u8>,
    joined_at: u64,
    left_at: u64,
}

impl CompletedSession {
    fn to_wire(&self, salt: &[u8; 32]) -> PlayerTelemetryInfo {
        PlayerTelemetryInfo {
            id: anonymize_player_uuid(salt, self.uuid),
            edition: self.edition,
            client_brand: self.client_brand.clone(),
            locale: self.locale.clone(),
            view_distance: self.view_distance,
            joined_at: self.joined_at,
            left_at: Some(self.left_at),
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn joined_at(session: &PlayerSession) -> u64 {
    unix_now().saturating_sub(session.joined.elapsed().as_secs())
}

/// Sessions that ended since the last heartbeat; kept only while telemetry runs
#[derive(Default)]
pub struct CompletedSessions {
    recording: AtomicBool,
    sessions: Mutex<Vec<CompletedSession>>,
}

impl CompletedSessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<CompletedSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn start_recording(&self) {
        self.recording.store(true, Ordering::Relaxed);
    }

    pub fn record(&self, session: &PlayerSession) {
        if !self.recording.load(Ordering::Relaxed) {
            return;
        }
        let (edition, client_brand, locale, view_distance) = client_meta(session);
        let mut sessions = self.lock();
        if sessions.len() < MAX_COMPLETED_SESSIONS_PER_HEARTBEAT {
            sessions.push(CompletedSession {
                uuid: session.uuid,
                edition,
                client_brand,
                locale,
                view_distance,
                joined_at: joined_at(session),
                left_at: unix_now(),
            });
        }
    }

    pub fn take(&self) -> Vec<CompletedSession> {
        std::mem::take(&mut *self.lock())
    }

    pub fn peek(&self, salt: &[u8; 32]) -> Vec<PlayerTelemetryInfo> {
        self.lock().iter().map(|s| s.to_wire(salt)).collect()
    }

    /// Puts back sessions a heartbeat failed to report, ahead of newer ones
    pub fn restore(&self, mut previous: Vec<CompletedSession>) {
        let mut sessions = self.lock();
        previous.truncate(MAX_COMPLETED_SESSIONS_PER_HEARTBEAT.saturating_sub(sessions.len()));
        previous.append(&mut sessions);
        *sessions = previous;
    }
}

/// The telemetry heartbeat payload transmitted to the backend.
/// Matches the Pumpkin Market API schema: https://market.pumpkinmc.org/api/docs/#/
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatPayload {
    /// The server software implementation type ("vine").
    pub server_type: String,
    /// The Vine proxy software version.
    pub server_version: String,
    /// The Minecraft game version string.
    pub minecraft_version: String,
    /// The network protocol version number.
    pub protocol_version: i32,
    /// Current number of connected players.
    pub online_players: usize,
    /// Maximum number of players allowed.
    pub max_players: u32,
    /// Whether players are checked with Mojang
    pub online_mode: bool,
    /// Host operating system name.
    pub os: String,
    /// Host CPU architecture.
    pub arch: String,
    /// Number of available CPU cores.
    pub cpu_cores: usize,
    /// CPU model name or brand.
    pub cpu_model: String,
    /// RAM allocated/used by the system in MiB.
    pub ram_allocated_mb: u64,
    /// Total physical RAM available to the system in MiB.
    pub total_ram_mb: u64,
    /// List of active plugins.
    pub plugins: Vec<PluginInfo>,
    /// Players online now (`left_at` empty) and sessions ended since the last heartbeat
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub players: Vec<PlayerTelemetryInfo>,
    /// The backends this proxy sends players to
    #[serde(default)]
    pub backends: Vec<ProxyBackendTelemetryInfo>,
    /// Telemetry public key of the Vine proxy in front of this one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_public_key: Option<String>,
    /// Whether the server has opted into public directory listing.
    pub is_public: bool,
    /// Public name of the server if opted into public directory listing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_name: Option<String>,
}

/// The response payload received from the telemetry backend.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatResponse {
    /// Response status ("ok", "throttled", etc.).
    pub status: String,
    /// Status or error message from the backend.
    #[serde(default)]
    pub message: String,
    /// Confirmed server public key acknowledged by the backend.
    #[serde(default)]
    pub server_public_key: String,
    /// Recommended seconds to wait before the next heartbeat.
    #[serde(default)]
    pub next_ping_seconds: u32,
}

/// Computes the signed data byte layout: `[timestamp_ascii_bytes] + [b'.'] + [raw_json_body_bytes]`.
#[must_use]
pub fn compute_signed_data(timestamp_str: &str, body_bytes: &[u8]) -> Vec<u8> {
    let mut signed_data = Vec::with_capacity(timestamp_str.len() + 1 + body_bytes.len());
    signed_data.extend_from_slice(timestamp_str.as_bytes());
    signed_data.push(b'.');
    signed_data.extend_from_slice(body_bytes);
    signed_data
}

/// Signs telemetry message data using an Ed25519 signing key and returns `(public_key_hex, signature_hex)`.
#[must_use]
pub fn sign_telemetry_payload(
    signing_key: &SigningKey,
    timestamp_str: &str,
    body_bytes: &[u8],
) -> (String, String) {
    let signed_data = compute_signed_data(timestamp_str, body_bytes);
    let signature = signing_key.sign(&signed_data);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let sig_hex = hex::encode(signature.to_bytes());
    (pubkey_hex, sig_hex)
}

/// Errors that can occur during telemetry request signature verification.
#[cfg(test)]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TelemetryVerificationError {
    #[error("Invalid timestamp string format")]
    InvalidTimestamp,
    #[error(
        "Timestamp drift exceeded: drift was {drift}s (max allowed is {MAX_CLOCK_DRIFT_SECS}s)"
    )]
    ClockDriftExceeded { drift: u64 },
    #[error("Invalid public key hex encoding")]
    InvalidPublicKeyHex,
    #[error("Invalid public key bytes: {0}")]
    InvalidPublicKey(String),
    #[error("Invalid signature hex encoding")]
    InvalidSignatureHex,
    #[error("Invalid signature bytes: {0}")]
    InvalidSignature(String),
    #[error("Signature verification failed: {0}")]
    VerificationFailed(String),
}

/// Verifies a signed telemetry request against an Ed25519 public key and timestamp.
///
/// Ensures clock drift between `current_time_secs` and `timestamp_str` does not exceed `±300` seconds.
#[cfg(test)]
pub fn verify_telemetry_request(
    pubkey_hex: &str,
    sig_hex: &str,
    timestamp_str: &str,
    body_bytes: &[u8],
    current_time_secs: u64,
) -> Result<(), TelemetryVerificationError> {
    let ts: u64 = timestamp_str
        .parse()
        .map_err(|_| TelemetryVerificationError::InvalidTimestamp)?;

    let drift = current_time_secs.abs_diff(ts);
    if drift > MAX_CLOCK_DRIFT_SECS {
        return Err(TelemetryVerificationError::ClockDriftExceeded { drift });
    }

    let pubkey_bytes =
        hex::decode(pubkey_hex).map_err(|_| TelemetryVerificationError::InvalidPublicKeyHex)?;
    let vk = VerifyingKey::try_from(pubkey_bytes.as_slice())
        .map_err(|e| TelemetryVerificationError::InvalidPublicKey(e.to_string()))?;

    let sig_bytes =
        hex::decode(sig_hex).map_err(|_| TelemetryVerificationError::InvalidSignatureHex)?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| TelemetryVerificationError::InvalidSignature(e.to_string()))?;

    let signed_data = compute_signed_data(timestamp_str, body_bytes);
    vk.verify(&signed_data, &sig)
        .map_err(|e| TelemetryVerificationError::VerificationFailed(e.to_string()))?;

    Ok(())
}

/// The service's base URL and its shutdown endpoint, for the configured heartbeat endpoint
fn resolve_telemetry_urls(endpoint: &str) -> (String, String) {
    let trimmed = endpoint.trim_end_matches('/');
    match trimmed.strip_suffix("/heartbeat") {
        Some(prefix) => {
            let base_url = prefix
                .strip_suffix("/api/v1/rest/telemetry")
                .or_else(|| prefix.strip_suffix("/api/v1/telemetry"))
                .or_else(|| prefix.strip_suffix("/v1"))
                .unwrap_or(prefix);
            (base_url.to_string(), format!("{prefix}/shutdown"))
        }
        None => {
            let shutdown_url = if trimmed.ends_with("/v1")
                || trimmed.ends_with("/api/v1/telemetry")
                || trimmed.ends_with("/api/v1/rest/telemetry")
            {
                format!("{trimmed}/shutdown")
            } else {
                format!("{trimmed}/v1/shutdown")
            };
            (trimmed.to_string(), shutdown_url)
        }
    }
}

/// Client for communicating with the Pumpkin telemetry backend.
pub struct TelemetryClient {
    pub signing_key: SigningKey,
    pub http_client: reqwest::Client,
    pub endpoint: String,
    pub api_base_url: String,
    pub shutdown_endpoint: String,
}

impl TelemetryClient {
    /// Creates a new `TelemetryClient` instance.
    #[must_use]
    pub fn new(signing_key: SigningKey, http_client: reqwest::Client, endpoint: String) -> Self {
        let (api_base_url, shutdown_endpoint) = resolve_telemetry_urls(&endpoint);
        Self {
            signing_key,
            http_client,
            endpoint,
            api_base_url,
            shutdown_endpoint,
        }
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    /// Loads an existing Ed25519 private key/seed from the given path or generates and persists a new one.
    pub fn load_or_generate_key(key_path: &Path) -> Result<SigningKey, std::io::Error> {
        if key_path.exists() {
            let bytes = std::fs::read(key_path)?;
            if bytes.len() == 32 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&bytes);
                return Ok(SigningKey::from_bytes(&seed));
            }
            tracing::warn!(
                "Failed to read valid 32-byte identity key from {}, generating a new one",
                key_path.display()
            );
        }

        // Generate new key
        let seed: [u8; 32] = rand::random();
        let key = SigningKey::from_bytes(&seed);

        if let Some(parent) = key_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        std::io::Write::write_all(&mut options.open(key_path)?, &seed)?;

        Ok(key)
    }

    /// Sends a signed heartbeat request to the telemetry backend.
    pub async fn send_heartbeat(
        &self,
        payload: &HeartbeatPayload,
    ) -> Result<HeartbeatResponse, reqwest::Error> {
        let body_bytes = serde_json::to_vec(payload).expect("Serialization failed");
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let timestamp_str = timestamp.to_string();

        let (pubkey_hex, sig_hex) =
            sign_telemetry_payload(&self.signing_key, &timestamp_str, &body_bytes);

        let response = self
            .http_client
            .post(&self.endpoint)
            .header("Content-Type", "application/json")
            .header(HEADER_PUBLIC_KEY, pubkey_hex)
            .header(HEADER_SIGNATURE, sig_hex)
            .header(HEADER_TIMESTAMP, timestamp_str)
            .body(body_bytes)
            .send()
            .await?
            .error_for_status()?
            .json::<HeartbeatResponse>()
            .await?;

        Ok(response)
    }

    /// Sends a signed server shutdown notice, with the sessions not reported yet
    pub async fn send_shutdown(
        &self,
        reason: Option<&str>,
        players: Vec<PlayerTelemetryInfo>,
    ) -> Result<(), reqwest::Error> {
        let payload = ShutdownPayload {
            reason: reason.unwrap_or("server shutdown").to_string(),
            players,
        };
        let body_bytes = serde_json::to_vec(&payload).expect("Serialization failed");
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let timestamp_str = timestamp.to_string();

        let (pubkey_hex, sig_hex) =
            sign_telemetry_payload(&self.signing_key, &timestamp_str, &body_bytes);

        self.http_client
            .post(&self.shutdown_endpoint)
            .header("Content-Type", "application/json")
            .header(HEADER_PUBLIC_KEY, pubkey_hex)
            .header(HEADER_SIGNATURE, sig_hex)
            .header(HEADER_TIMESTAMP, timestamp_str)
            .body(body_bytes)
            .send()
            .await?
            .error_for_status()?;

        Ok(())
    }
}

/// Resolves the server identity key by checking default locations or generating a new one.
#[must_use]
pub fn resolve_identity_key() -> SigningKey {
    let path = std::iter::once(IDENTITY_KEY_PATH)
        .chain(LEGACY_IDENTITY_KEY_PATHS.iter().copied())
        .map(Path::new)
        .find(|path| path.exists())
        .unwrap_or(Path::new(IDENTITY_KEY_PATH));

    TelemetryClient::load_or_generate_key(path).unwrap_or_else(|err| {
        tracing::warn!(
            "Failed to persist telemetry identity key at {}: {err}, using ephemeral key",
            path.display()
        );
        let seed: [u8; 32] = rand::random();
        SigningKey::from_bytes(&seed)
    })
}

/// A secret salt derived from the identity key, so player UUIDs hash differently on every proxy
#[must_use]
pub fn derive_player_telemetry_salt(signing_key: &SigningKey) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"pumpkin-telemetry-player-salt-v1:");
    hasher.update(signing_key.to_bytes());
    hasher.finalize().into()
}

/// The player's UUID hashed with this proxy's salt, as 32 hex characters
#[must_use]
pub fn anonymize_player_uuid(salt: &[u8; 32], player_uuid: uuid::Uuid) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(player_uuid.as_bytes());
    hex::encode(&hasher.finalize()[..16])
}

struct HostInfo {
    os: String,
    arch: String,
    cpu_cores: usize,
    cpu_model: String,
    total_ram_mb: u64,
}

fn host_info() -> &'static HostInfo {
    static HOST: OnceLock<HostInfo> = OnceLock::new();
    HOST.get_or_init(|| {
        let os = sysinfo::System::long_os_version().unwrap_or_else(|| {
            let name = sysinfo::System::name().unwrap_or_else(|| std::env::consts::OS.to_string());
            sysinfo::System::os_version().map_or(name.clone(), |ver| format!("{name} {ver}"))
        });
        let (total_ram_mb, cpu_model) = if sysinfo::IS_SUPPORTED_SYSTEM {
            let mut sys = sysinfo::System::new();
            sys.refresh_memory();
            sys.refresh_cpu_all();
            let cpu_model = sys
                .cpus()
                .first()
                .map(|c| c.brand().trim().to_string())
                .filter(|brand| !brand.is_empty())
                .unwrap_or_else(|| "Unknown".to_string());
            (sys.total_memory() / (1024 * 1024), cpu_model)
        } else {
            (0, "Unknown".to_string())
        };
        HostInfo {
            os,
            arch: std::env::consts::ARCH.to_string(),
            cpu_cores: std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get),
            cpu_model,
            total_ram_mb,
        }
    })
}

/// The operating system's name and version
pub fn host_os() -> String {
    host_info().os.clone()
}

fn used_ram_mb() -> u64 {
    if !sysinfo::IS_SUPPORTED_SYSTEM {
        return 0;
    }
    let mut sys = sysinfo::System::new();
    sys.refresh_memory();
    sys.used_memory() / (1024 * 1024)
}

fn client_meta(
    session: &PlayerSession,
) -> (PlayerEdition, Option<String>, Option<String>, Option<u8>) {
    let brand = session
        .client_brand
        .as_deref()
        .map(|b| {
            b.chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
                .trim()
                .to_string()
        })
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| "vanilla".to_string());
    let locale = session.locale.as_deref().and_then(|locale| {
        let locale: String = locale
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(16)
            .collect();
        (!locale.is_empty()).then_some(locale)
    });
    (
        PlayerEdition::Java,
        Some(brand),
        locale,
        session.view_distance,
    )
}

fn online_players_telemetry(
    session_manager: &SessionManager,
    salt: &[u8; 32],
    mut players: Vec<PlayerTelemetryInfo>,
) -> Vec<PlayerTelemetryInfo> {
    for session in session_manager
        .list_sessions()
        .into_iter()
        .take(MAX_TELEMETRY_PLAYERS)
    {
        let (edition, client_brand, locale, view_distance) = client_meta(&session);
        players.push(PlayerTelemetryInfo {
            id: anonymize_player_uuid(salt, session.uuid),
            edition,
            client_brand,
            locale,
            view_distance,
            joined_at: joined_at(&session),
            left_at: None,
        });
    }
    players
}

/// Every online player as a session ended now, for the shutdown notice
fn ended_by_shutdown(
    session_manager: &SessionManager,
    salt: &[u8; 32],
) -> Vec<PlayerTelemetryInfo> {
    let now = unix_now();
    let mut players: Vec<_> = session_manager
        .completed_sessions()
        .take()
        .iter()
        .map(|s| s.to_wire(salt))
        .collect();
    let online = online_players_telemetry(session_manager, salt, Vec::new());
    players.extend(online.into_iter().map(|mut player| {
        player.left_at = Some(now);
        player
    }));
    players.truncate(MAX_COMPLETED_SESSIONS_PER_HEARTBEAT);
    players
}

/// A 64-character hex Ed25519 public key in lowercase; none if it is malformed or this proxy's own
#[must_use]
pub fn normalize_ed25519_pubkey_hex(raw: &str, self_pubkey_hex: Option<&str>) -> Option<String> {
    let key = raw.trim().to_ascii_lowercase();
    if key.len() != 64
        || !key.chars().all(|c| c.is_ascii_hexdigit())
        || self_pubkey_hex.is_some_and(|own| own.eq_ignore_ascii_case(&key))
    {
        return None;
    }
    VerifyingKey::try_from(hex::decode(&key).ok()?.as_slice()).ok()?;
    Some(key)
}

/// The configured backends, the one players join first leading
#[must_use]
pub fn collect_configured_backends_telemetry(
    config: &Config,
    session_manager: Option<&SessionManager>,
    reachability: Option<&HashMap<String, bool>>,
    self_pubkey_hex: Option<&str>,
) -> Vec<ProxyBackendTelemetryInfo> {
    let counts = session_manager.map(|manager| {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for session in manager.list_sessions() {
            *counts.entry(session.current_server).or_default() += 1;
        }
        counts
    });
    let first = config.routing.first_server();
    let mut servers = config.sorted_servers();
    servers.sort_by_key(|(name, _)| name.as_str() != first);

    servers
        .into_iter()
        .take(MAX_TELEMETRY_BACKENDS)
        .filter_map(|(name, backend)| {
            let clean: String = name
                .chars()
                .filter(|c| !c.is_control() && *c != '<' && *c != '>')
                .take(48)
                .collect::<String>()
                .trim()
                .to_string();
            (!clean.is_empty()).then(|| ProxyBackendTelemetryInfo {
                name: clean,
                server_public_key: backend
                    .public_key
                    .as_deref()
                    .and_then(|key| normalize_ed25519_pubkey_hex(key, self_pubkey_hex)),
                is_default: Some(name == first),
                is_online: reachability.and_then(|r| r.get(name).copied()),
                online_players: counts
                    .as_ref()
                    .map(|c| c.get(name).copied().unwrap_or(0).min(100_000) as i32),
            })
        })
        .collect()
}

/// The configured backends, each checked with a TCP connection
pub async fn probe_backends_telemetry(
    config: &Config,
    session_manager: Option<&SessionManager>,
    self_pubkey_hex: Option<&str>,
) -> Vec<ProxyBackendTelemetryInfo> {
    let mut probes = JoinSet::new();
    for (name, backend) in config.servers.iter().take(MAX_TELEMETRY_BACKENDS) {
        let name = name.clone();
        let address = backend.address.trim().to_string();
        probes.spawn(async move {
            let up = !address.is_empty()
                && matches!(
                    tokio::time::timeout(
                        BACKEND_PROBE_TIMEOUT,
                        tokio::net::TcpStream::connect(&address)
                    )
                    .await,
                    Ok(Ok(_))
                );
            (name, up)
        });
    }
    let mut reachability = HashMap::new();
    while let Some(Ok((name, up))) = probes.join_next().await {
        reachability.insert(name, up);
    }
    collect_configured_backends_telemetry(
        config,
        session_manager,
        Some(&reachability),
        self_pubkey_hex,
    )
}

async fn plugins_telemetry(plugin_manager: Option<&PluginManager>) -> Vec<PluginInfo> {
    let Some(plugin_manager) = plugin_manager else {
        return Vec::new();
    };
    plugin_manager
        .plugin_list()
        .await
        .into_iter()
        .filter(|(_, disabled)| !disabled)
        .map(|(metadata, _)| PluginInfo {
            name: metadata.name,
            version: metadata.version,
            language: metadata.language,
        })
        .collect()
}

/// A heartbeat of how the proxy is now, without taking the ended sessions it reports; `/vine link`
/// sends it so the account sees the proxy right away
pub async fn build_live_heartbeat_payload(
    config: &Config,
    session_manager: &SessionManager,
    plugin_manager: Option<&PluginManager>,
    signing_key: &SigningKey,
) -> HeartbeatPayload {
    let self_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let salt = derive_player_telemetry_salt(signing_key);
    let completed = session_manager.completed_sessions().peek(&salt);
    build_heartbeat_payload(
        config,
        session_manager.count(),
        plugins_telemetry(plugin_manager).await,
        online_players_telemetry(session_manager, &salt, completed),
        probe_backends_telemetry(config, Some(session_manager), Some(&self_pubkey_hex)).await,
        Some(&self_pubkey_hex),
    )
}

/// Builds the telemetry heartbeat payload from current proxy runtime state.
#[must_use]
pub fn build_heartbeat_payload(
    config: &Config,
    online_players: usize,
    plugins: Vec<PluginInfo>,
    players: Vec<PlayerTelemetryInfo>,
    backends: Vec<ProxyBackendTelemetryInfo>,
    self_pubkey_hex: Option<&str>,
) -> HeartbeatPayload {
    let host = host_info();
    let mc_ver = crate::protocol::ProtocolVersion(config.motd.protocol_version.max(0) as u32);
    let minecraft_version = if mc_ver.is_known() {
        mc_ver.name()
    } else {
        crate::protocol::ProtocolVersion::latest().name()
    };
    let max_players = if config.bedrock.enabled && config.bedrock.max_players > 0 {
        config.motd.max_players.max(config.bedrock.max_players)
    } else {
        config.motd.max_players
    };
    let is_public = config.telemetry.public;

    HeartbeatPayload {
        server_type: "vine".to_string(),
        server_version: env!("CARGO_PKG_VERSION").to_string(),
        minecraft_version,
        protocol_version: config.motd.protocol_version,
        online_players,
        max_players,
        online_mode: config.server.online_mode,
        os: host.os.clone(),
        arch: host.arch.clone(),
        cpu_cores: host.cpu_cores,
        cpu_model: host.cpu_model.clone(),
        ram_allocated_mb: used_ram_mb(),
        total_ram_mb: host.total_ram_mb,
        plugins,
        players,
        backends,
        upstream_public_key: config
            .telemetry
            .upstream_public_key
            .as_deref()
            .and_then(|key| normalize_ed25519_pubkey_hex(key, self_pubkey_hex)),
        is_public,
        public_name: if is_public {
            config.telemetry.server_name.clone()
        } else {
            None
        },
    }
}

/// The HTTP client telemetry and `/vine link` use
pub fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    pumpkin_auth::client_builder()
        .timeout(Duration::from_secs(10))
        .user_agent(format!("Vine-Proxy/{}", env!("CARGO_PKG_VERSION")))
        .build()
}

pub fn start_telemetry(
    config: Arc<RwLock<Arc<Config>>>,
    online_players: Arc<AtomicUsize>,
    session_manager: Arc<SessionManager>,
    plugin_manager: Arc<PluginManager>,
    mut shutdown_rx: broadcast::Receiver<()>,
) -> Option<tokio::task::JoinHandle<()>> {
    let current = move || {
        config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    };
    let initial = current();
    if !initial.telemetry.enabled {
        tracing::trace!("Telemetry is disabled in configuration.");
        return None;
    }

    tracing::debug!(
        "Anonymous server telemetry is enabled. Sending periodic heartbeats to {}",
        initial.telemetry.endpoint
    );

    let client = match http_client() {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!("Failed to create telemetry HTTP client: {err}");
            return None;
        }
    };

    let signing_key = resolve_identity_key();
    let salt = derive_player_telemetry_salt(&signing_key);
    let telemetry_client = Arc::new(TelemetryClient::new(
        signing_key,
        client,
        initial.telemetry.endpoint.clone(),
    ));
    let self_pubkey_hex = telemetry_client.public_key_hex();
    session_manager.completed_sessions().start_recording();

    let interval_secs = initial.telemetry.interval_secs.max(60);

    let handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let config = current();
                    if !config.telemetry.enabled {
                        continue;
                    }
                    let completed = session_manager.completed_sessions().take();
                    let players = online_players_telemetry(
                        &session_manager,
                        &salt,
                        completed.iter().map(|s| s.to_wire(&salt)).collect(),
                    );
                    let payload = build_heartbeat_payload(
                        &config,
                        online_players.load(Ordering::Relaxed),
                        plugins_telemetry(Some(&plugin_manager)).await,
                        players,
                        probe_backends_telemetry(
                            &config,
                            Some(&session_manager),
                            Some(&self_pubkey_hex),
                        )
                        .await,
                        Some(&self_pubkey_hex),
                    );

                    match telemetry_client.send_heartbeat(&payload).await {
                        Ok(resp) => {
                            tracing::trace!(
                                "Telemetry heartbeat successfully transmitted (status: {}, public_key: {})",
                                resp.status,
                                resp.server_public_key
                            );
                        }
                        Err(err) => {
                            session_manager.completed_sessions().restore(completed);
                            tracing::debug!("Telemetry heartbeat failed to send: {err}");
                        }
                    }
                }
                _ = shutdown_rx.recv() => {
                    tracing::trace!("Telemetry task received shutdown signal.");
                    break;
                }
            }
        }

        tracing::debug!("Sending server shutdown notice to telemetry backend...");
        let players = ended_by_shutdown(&session_manager, &salt);
        match telemetry_client
            .send_shutdown(Some("server shutdown"), players)
            .await
        {
            Ok(()) => {
                tracing::debug!(
                    "Telemetry shutdown notification successfully acknowledged by backend."
                );
            }
            Err(err) => {
                tracing::warn!("Telemetry shutdown message failed to send: {err}");
            }
        }
    });

    Some(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_key_generation_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join(IDENTITY_KEY_PATH);

        assert!(!key_path.exists());
        let key1 = TelemetryClient::load_or_generate_key(&key_path).unwrap();
        assert!(key_path.exists());

        // Check key file has 32 bytes
        let file_bytes = std::fs::read(&key_path).unwrap();
        assert_eq!(file_bytes.len(), 32);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::metadata(&key_path).unwrap().permissions();
            assert_eq!(perms.mode() & 0o777, 0o600);
        }

        // Reload existing key
        let key2 = TelemetryClient::load_or_generate_key(&key_path).unwrap();
        assert_eq!(
            key1.verifying_key().to_bytes(),
            key2.verifying_key().to_bytes()
        );

        // Corrupted file test (not 32 bytes)
        std::fs::write(&key_path, b"corrupted-key-data").unwrap();
        let key3 = TelemetryClient::load_or_generate_key(&key_path).unwrap();
        assert_ne!(
            key1.verifying_key().to_bytes(),
            key3.verifying_key().to_bytes()
        );
        let new_file_bytes = std::fs::read(&key_path).unwrap();
        assert_eq!(new_file_bytes.len(), 32);
    }

    #[test]
    fn heartbeat_payload_serialization() {
        let payload = HeartbeatPayload {
            server_type: "vine".to_string(),
            server_version: "0.1.0".to_string(),
            minecraft_version: "26.2".to_string(),
            protocol_version: 776,
            online_players: 15,
            max_players: 100,
            os: "Linux 6.8.0".to_string(),
            arch: "x86_64".to_string(),
            cpu_cores: 8,
            cpu_model: "AMD Ryzen 7".to_string(),
            ram_allocated_mb: 2048,
            total_ram_mb: 16384,
            plugins: vec![],
            online_mode: true,
            players: vec![],
            backends: vec![],
            upstream_public_key: None,
            is_public: true,
            public_name: Some("My Vine Proxy".to_string()),
        };

        let json_str = serde_json::to_string_pretty(&payload).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();

        // server_id must be completely removed
        assert!(parsed.get("server_id").is_none());

        assert_eq!(parsed["server_type"], "vine");
        assert_eq!(parsed["server_version"], "0.1.0");
        assert_eq!(parsed["minecraft_version"], "26.2");
        assert_eq!(parsed["protocol_version"], 776);
        assert_eq!(parsed["online_players"], 15);
        assert_eq!(parsed["max_players"], 100);
        assert_eq!(parsed["os"], "Linux 6.8.0");
        assert_eq!(parsed["arch"], "x86_64");
        assert_eq!(parsed["cpu_cores"], 8);
        assert_eq!(parsed["cpu_model"], "AMD Ryzen 7");
        assert_eq!(parsed["ram_allocated_mb"], 2048);
        assert_eq!(parsed["total_ram_mb"], 16384);
        assert_eq!(parsed["is_public"], true);
        assert_eq!(parsed["public_name"], "My Vine Proxy");
        assert_eq!(parsed["plugins"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn heartbeat_response_deserialization() {
        let json_data = r#"{
            "status": "ok",
            "message": "Heartbeat accepted",
            "server_public_key": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "next_ping_seconds": 300
        }"#;

        let resp: HeartbeatResponse = serde_json::from_str(json_data).unwrap();
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.message, "Heartbeat accepted");
        assert_eq!(
            resp.server_public_key,
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        );
        assert_eq!(resp.next_ping_seconds, 300);
    }

    #[test]
    fn message_signing_and_verification() {
        let seed = [42u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let timestamp_str = "1757185000";
        let body = br#"{"server_type":"vine","online_players":5}"#;

        // Verify signed data format: "{timestamp}.{body}"
        let signed_data = compute_signed_data(timestamp_str, body);
        let expected_prefix = format!("{timestamp_str}.");
        assert!(signed_data.starts_with(expected_prefix.as_bytes()));
        assert_eq!(&signed_data[expected_prefix.len()..], body);

        // Sign payload
        let (pubkey_hex, sig_hex) = sign_telemetry_payload(&signing_key, timestamp_str, body);
        assert_eq!(pubkey_hex.len(), 64);
        assert_eq!(sig_hex.len(), 128);

        // All hex chars must be lowercase
        assert_eq!(pubkey_hex, pubkey_hex.to_lowercase());
        assert_eq!(sig_hex, sig_hex.to_lowercase());

        // Verify with matching timestamp
        let current_time: u64 = 1757185100; // 100s drift (within 300s)
        let verify_result =
            verify_telemetry_request(&pubkey_hex, &sig_hex, timestamp_str, body, current_time);
        assert!(verify_result.is_ok());

        // Drift exceeded (> 300s)
        let expired_time: u64 = 1757185000 + 301;
        let expired_result =
            verify_telemetry_request(&pubkey_hex, &sig_hex, timestamp_str, body, expired_time);
        assert!(matches!(
            expired_result,
            Err(TelemetryVerificationError::ClockDriftExceeded { .. })
        ));

        // Corrupted signature
        let mut corrupted_sig = sig_hex.clone();
        let flipped_char = if corrupted_sig.starts_with('0') {
            '1'
        } else {
            '0'
        };
        corrupted_sig.replace_range(0..1, &flipped_char.to_string());
        let corrupted_result = verify_telemetry_request(
            &pubkey_hex,
            &corrupted_sig,
            timestamp_str,
            body,
            current_time,
        );
        assert!(matches!(
            corrupted_result,
            Err(TelemetryVerificationError::VerificationFailed(_))
        ));

        // Corrupted body
        let tampered_body = br#"{"server_type":"vine","online_players":6}"#;
        let tampered_result = verify_telemetry_request(
            &pubkey_hex,
            &sig_hex,
            timestamp_str,
            tampered_body,
            current_time,
        );
        assert!(matches!(
            tampered_result,
            Err(TelemetryVerificationError::VerificationFailed(_))
        ));
    }

    #[tokio::test]
    async fn telemetry_client_send_heartbeat_and_shutdown() {
        use axum::Router;
        use axum::extract::Request;
        use axum::http::StatusCode;
        use axum::http::header::CONTENT_TYPE;
        use axum::response::IntoResponse;
        use axum::routing::post;

        let seed = [7u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let expected_pubkey = hex::encode(signing_key.verifying_key().to_bytes());

        // Set up mock axum server
        let app = Router::new()
            .route(
                "/api/v1/rest/telemetry/heartbeat",
                post(move |req: Request| async move {
                    let headers = req.headers().clone();
                    let pubkey = headers.get(HEADER_PUBLIC_KEY).and_then(|v| v.to_str().ok());
                    let signature = headers.get(HEADER_SIGNATURE).and_then(|v| v.to_str().ok());
                    let timestamp = headers.get(HEADER_TIMESTAMP).and_then(|v| v.to_str().ok());

                    let (Some(pubkey), Some(sig), Some(ts)) = (pubkey, signature, timestamp) else {
                        return (StatusCode::UNAUTHORIZED, "Missing required headers")
                            .into_response();
                    };

                    let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                        .await
                        .unwrap();

                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs();

                    if verify_telemetry_request(pubkey, sig, ts, &body, now).is_err() {
                        return (StatusCode::UNAUTHORIZED, "Invalid signature").into_response();
                    }

                    let response = HeartbeatResponse {
                        status: "ok".to_string(),
                        message: "Heartbeat accepted".to_string(),
                        server_public_key: pubkey.to_string(),
                        next_ping_seconds: 300,
                    };
                    let json_bytes = serde_json::to_vec(&response).unwrap();
                    (
                        StatusCode::OK,
                        [(CONTENT_TYPE, "application/json")],
                        json_bytes,
                    )
                        .into_response()
                }),
            )
            .route(
                "/api/v1/rest/telemetry/shutdown",
                post(move |req: Request| async move {
                    let headers = req.headers().clone();
                    let pubkey = headers.get(HEADER_PUBLIC_KEY).and_then(|v| v.to_str().ok());
                    let signature = headers.get(HEADER_SIGNATURE).and_then(|v| v.to_str().ok());
                    let timestamp = headers.get(HEADER_TIMESTAMP).and_then(|v| v.to_str().ok());

                    let (Some(pubkey), Some(sig), Some(ts)) = (pubkey, signature, timestamp) else {
                        return (StatusCode::UNAUTHORIZED, "Missing headers").into_response();
                    };

                    let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                        .await
                        .unwrap();

                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs();

                    if verify_telemetry_request(pubkey, sig, ts, &body, now).is_err() {
                        return (StatusCode::UNAUTHORIZED, "Invalid signature").into_response();
                    }

                    (StatusCode::OK, "Shutdown received").into_response()
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let endpoint = format!("http://127.0.0.1:{port}/api/v1/rest/telemetry/heartbeat");
        let http_client = pumpkin_auth::client();
        let client = TelemetryClient::new(signing_key, http_client, endpoint);

        let payload = HeartbeatPayload {
            server_type: "vine".to_string(),
            server_version: "0.1.0".to_string(),
            minecraft_version: "26.2".to_string(),
            protocol_version: 776,
            online_players: 1,
            max_players: 20,
            os: "Linux".to_string(),
            arch: "x86_64".to_string(),
            cpu_cores: 4,
            cpu_model: "Test CPU".to_string(),
            ram_allocated_mb: 1024,
            total_ram_mb: 2048,
            plugins: vec![],
            online_mode: true,
            players: vec![],
            backends: vec![],
            upstream_public_key: None,
            is_public: false,
            public_name: None,
        };

        // Send valid heartbeat -> 200 OK
        let resp = client.send_heartbeat(&payload).await.unwrap();
        assert_eq!(resp.status, "ok");
        assert_eq!(resp.message, "Heartbeat accepted");
        assert_eq!(resp.server_public_key, expected_pubkey);
        assert_eq!(resp.next_ping_seconds, 300);

        // Send valid shutdown -> 200 OK
        let shutdown_res = client.send_shutdown(Some("maintenance"), Vec::new()).await;
        assert!(shutdown_res.is_ok());

        // Test invalid signature / unauthorized
        let body_bytes = serde_json::to_vec(&payload).unwrap();
        let timestamp_str = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let response = pumpkin_auth::client()
            .post(format!(
                "http://127.0.0.1:{port}/api/v1/rest/telemetry/heartbeat"
            ))
            .header("Content-Type", "application/json")
            .header(HEADER_PUBLIC_KEY, &expected_pubkey)
            .header(HEADER_SIGNATURE, "00".repeat(64)) // invalid signature
            .header(HEADER_TIMESTAMP, timestamp_str)
            .body(body_bytes)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn telemetry_client_resolves_canonical_and_legacy_urls() {
        let (base, shutdown) =
            resolve_telemetry_urls("https://telemetry.pumpkinmc.org/v1/heartbeat");
        assert_eq!(base, "https://telemetry.pumpkinmc.org");
        assert_eq!(shutdown, "https://telemetry.pumpkinmc.org/v1/shutdown");

        let (legacy_base, legacy_shutdown) =
            resolve_telemetry_urls("https://market.pumpkinmc.org/api/v1/rest/telemetry/heartbeat");
        assert_eq!(legacy_base, "https://market.pumpkinmc.org");
        assert_eq!(
            legacy_shutdown,
            "https://market.pumpkinmc.org/api/v1/rest/telemetry/shutdown"
        );
    }

    #[test]
    fn player_uuid_anonymization_is_deterministic_per_server_and_isolated_across_servers() {
        let salt_a = derive_player_telemetry_salt(&SigningKey::from_bytes(&[11u8; 32]));
        let salt_b = derive_player_telemetry_salt(&SigningKey::from_bytes(&[22u8; 32]));
        let player_uuid = uuid::Uuid::from_u128(0x069a79f4_44e9_4726_a5be_fca90e38aaf5);

        let anon_a = anonymize_player_uuid(&salt_a, player_uuid);
        assert_eq!(anon_a.len(), 32);
        assert!(
            anon_a
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(anon_a, anonymize_player_uuid(&salt_a, player_uuid));
        assert_ne!(anon_a, anonymize_player_uuid(&salt_b, player_uuid));
    }

    #[tokio::test]
    async fn backend_topology_collection_and_tcp_probe() {
        let self_pub = hex::encode(
            SigningKey::from_bytes(&[1u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let lobby_pub = hex::encode(
            SigningKey::from_bytes(&[2u8; 32])
                .verifying_key()
                .to_bytes(),
        )
        .to_ascii_uppercase();

        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap().to_string();
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap().to_string();
        drop(dead);

        let mut cfg = Config::default();
        cfg.servers.clear();
        cfg.routing.try_servers = vec!["lobby".to_string()];
        let backend = |address: String, public_key: &str| crate::config::BackendConfig {
            address,
            forwarding: crate::config::ForwardingMode::None,
            secret: None,
            public_key: Some(public_key.to_string()),
            icon_path: None,
            motd: None,
        };
        cfg.servers
            .insert("lobby".to_string(), backend(live_addr, &lobby_pub));
        cfg.servers
            .insert("survival".to_string(), backend(dead_addr, &self_pub));

        let manager = Arc::new(SessionManager::new());
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let _guard = manager
            .try_register(PlayerSession {
                username: "Alex".to_string(),
                uuid: uuid::Uuid::new_v4(),
                current_server: "lobby".to_string(),
                action_tx: tx,
                client_ip: "127.0.0.1".to_string(),
                client_port: 0,
                protocol_version: 776,
                locale: None,
                locale_override: None,
                client_brand: None,
                view_distance: None,
                joined: std::time::Instant::now(),
                plugin_waiting: Default::default(),
            })
            .unwrap();

        let backends = probe_backends_telemetry(&cfg, Some(&manager), Some(&self_pub)).await;
        assert_eq!(backends.len(), 2);
        assert_eq!(backends[0].name, "lobby");
        assert_eq!(
            backends[0].server_public_key.as_deref(),
            Some(lobby_pub.to_ascii_lowercase().as_str())
        );
        assert_eq!(backends[0].is_default, Some(true));
        assert_eq!(backends[0].is_online, Some(true));
        assert_eq!(backends[0].online_players, Some(1));

        assert_eq!(backends[1].name, "survival");
        assert_eq!(backends[1].server_public_key, None);
        assert_eq!(backends[1].is_default, Some(false));
        assert_eq!(backends[1].is_online, Some(false));
        assert_eq!(backends[1].online_players, Some(0));
    }
}
