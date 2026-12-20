use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::protocol::{Frame, PacketReader, PacketWriter};
use bytes::Bytes;
use pumpkin_protocol::codec::var_int::VarInt;
use pumpkin_protocol::java::client::config::CConfigDisconnect;
use pumpkin_protocol::java::client::play::{
    CCommandSuggestions, CPlayDisconnect, CStartConfiguration, CSystemChatMessage, CTransfer,
};
use pumpkin_protocol::java::server::config::{SClientInformationConfig, SPluginMessage};
use pumpkin_protocol::java::server::login::SLoginAcknowledged;
use pumpkin_protocol::java::server::play::{
    SChatCommand, SChatMessage, SClientInformationPlay, SCommandSuggestion, SCustomPayload,
};
use pumpkin_protocol::packet::MultiVersionJavaPacket;
use pumpkin_protocol::ser::NetworkReadSliceExt;
use pumpkin_protocol::{ConnectionState, ServerPacket};
use pumpkin_util::text::TextComponent;
use pumpkin_util::version::JavaMinecraftVersion;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::auth::AuthenticatedPlayer;
use crate::backend::packet_ids;
use crate::backend::suggestions::{
    PendingSuggestion, decode_backend_suggestions, inject_proxy_commands,
};
use crate::command::{CommandDispatcher, CommandSender, ProxyCommandSource};
use crate::config::{BackendConfig, Config, NetworkConfig};
use crate::plugin::PluginManager;
use crate::plugin::api::{
    PlayerChatEvent, PlayerCommandEvent, PlayerDisconnectEvent, PlayerJoinEvent,
    PluginMessageEvent, ServerConnectEvent, ServerConnectedEvent,
};
use crate::security::PacketRateLimiter;
use crate::session::{PlayerAction, PlayerSession, SessionManager};

#[derive(Error, Debug)]
pub enum BridgeError {
    #[error("Failed to connect to backend server '{0}': {1}")]
    ConnectFailed(String, std::io::Error),
    #[error("Backend communication error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Packet decode error: {0}")]
    DecodeError(String),
    #[error("Packet encode error: {0}")]
    EncodeError(String),
    #[error("Backend server '{0}' login timed out")]
    LoginTimeout(String),
    #[error("Backend disconnected player during login: {0}")]
    LoginDisconnected(String),
    #[error("Velocity forwarding error: {0}")]
    VelocityError(String),
    #[error("Vine forwarding error: {0}")]
    VineError(String),
}

#[derive(Debug)]
pub enum TunnelExit {
    /// Client disconnected or connection closed
    ClientDisconnected,
    /// Player requested switch to another backend server
    Connect { server_name: String },
    /// Direct client transfer requested
    Transfer { host: String, port: u16 },
    /// Proxy-initiated disconnect (kick, `/stop`, `/end`, plugin kick, or proxy shutdown)
    ProxyDisconnected { reason: String },
    /// Backend server closed connection or sent disconnect/kick
    BackendDisconnected { reason: Option<String> },
}

pub struct BackendBridge {
    server_name: String,
    config: BackendConfig,
    fallback_server: Option<(String, BackendConfig)>,
    pub(super) client_ip: IpAddr,
    pub(super) client_version: JavaMinecraftVersion,
    pub(super) virtual_host: String,
    pub(super) player: AuthenticatedPlayer,
    max_packets_per_sec: u32,
    online_players: Arc<AtomicUsize>,
    pub(super) network_config: Arc<NetworkConfig>,
    pub(super) compression_level: i32,
    session_manager: Arc<SessionManager>,
    command_dispatcher: Arc<CommandDispatcher>,
    proxy_config: Arc<Config>,
    plugin_manager: Arc<PluginManager>,
}

impl BackendBridge {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server_name: String,
        config: BackendConfig,
        fallback_server: Option<(String, BackendConfig)>,
        client_ip: IpAddr,
        client_version: JavaMinecraftVersion,
        virtual_host: String,
        player: AuthenticatedPlayer,
        max_packets_per_sec: u32,
        online_players: Arc<AtomicUsize>,
        network_config: Arc<NetworkConfig>,
        compression_level: i32,
        session_manager: Arc<SessionManager>,
        command_dispatcher: Arc<CommandDispatcher>,
        proxy_config: Arc<Config>,
        plugin_manager: Arc<PluginManager>,
    ) -> Self {
        Self {
            server_name,
            config,
            fallback_server,
            client_ip,
            client_version,
            virtual_host,
            player,
            max_packets_per_sec,
            online_players,
            network_config,
            compression_level,
            session_manager,
            command_dispatcher,
            proxy_config,
            plugin_manager,
        }
    }

    /// Establishes connection to backend, handles login handshake, and tunnels packets
    pub async fn run<R, W>(
        self,
        mut client_decoder: PacketReader<R>,
        mut client_encoder: PacketWriter<W>,
        mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
    ) -> Result<(), BridgeError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        info!(
            "Connecting player '{}' ({}) to backend server '{}' at {}",
            self.player.username, self.player.id, self.server_name, self.config.address
        );

        let mut current_server_name = self.server_name.clone();

        let mut connect_event = ServerConnectEvent {
            uuid: self.player.id.to_string(),
            username: self.player.username.clone(),
            current_server: None,
            target_server: current_server_name.clone(),
            cancelled: false,
            cancel_reason: None,
        };
        self.plugin_manager
            .fire_server_connect(&mut connect_event)
            .await;
        if connect_event.cancelled {
            let reason = connect_event
                .cancel_reason
                .unwrap_or_else(|| "Connection cancelled by plugin".to_string());
            warn!(
                "Player '{}' connection to '{}' cancelled by plugin: {}",
                self.player.username, connect_event.target_server, reason
            );
            return Err(BridgeError::VineError(reason));
        }
        current_server_name = connect_event.target_server;

        let initial_backend_cfg = if current_server_name == self.server_name {
            self.config.clone()
        } else if let Some(cfg) = self.proxy_config.servers.get(&current_server_name) {
            cfg.clone()
        } else {
            self.config.clone()
        };

        let (mut backend_decoder, mut backend_encoder, success_bytes) = match self
            .login_backend(&current_server_name, &initial_backend_cfg)
            .await
        {
            Ok(res) => res,
            Err(e) => {
                if let Some((fb_name, fb_cfg)) = &self.fallback_server {
                    if fb_name != &current_server_name {
                        warn!(
                            "Primary server '{}' unreachable ({}), attempting failover to fallback server '{}' at {}",
                            current_server_name, e, fb_name, fb_cfg.address
                        );
                        current_server_name = fb_name.clone();
                        self.login_backend(&current_server_name, fb_cfg).await?
                    } else {
                        return Err(e);
                    }
                } else {
                    return Err(e);
                }
            }
        };

        // Forward login success packet to the client
        client_encoder
            .queue(&success_bytes)
            .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
        client_encoder
            .flush()
            .await
            .map_err(|e| BridgeError::EncodeError(e.to_string()))?;

        // Owns the online counter and the session registration; cleans both up on any exit,
        // including panics and task cancellation.
        let mut connection_guard = ConnectionGuard::new(
            self.online_players.clone(),
            self.session_manager.clone(),
            self.player.username.clone(),
        );
        info!(
            "Player '{}' is now connected to backend '{}'! Online players: {}",
            self.player.username,
            current_server_name,
            self.online_players.load(Ordering::Relaxed)
        );

        let connected_event = ServerConnectedEvent {
            uuid: self.player.id.to_string(),
            username: self.player.username.clone(),
            server_name: current_server_name.clone(),
        };
        self.plugin_manager
            .fire_server_connected(&connected_event)
            .await;

        let join_event = PlayerJoinEvent {
            uuid: self.player.id.to_string(),
            username: self.player.username.clone(),
            client_ip: self.client_ip.to_string(),
            initial_server: current_server_name.clone(),
        };
        self.plugin_manager.fire_player_join(&join_event).await;

        let (action_tx, mut action_rx) = tokio::sync::mpsc::unbounded_channel();
        let previous_session = self.session_manager.register(PlayerSession {
            username: self.player.username.clone(),
            uuid: self.player.id,
            current_server: current_server_name.clone(),
            action_tx: action_tx.clone(),
            client_ip: self.client_ip.to_string(),
            protocol_version: self.client_version.protocol_version() as u32,
            client_brand: None,
            locale: None,
            view_distance: None,
        });
        connection_guard.attach_session(action_tx.clone());
        if let Some(previous) = previous_session {
            // Same username logged in again: drop the older connection (as the vanilla server
            // does) instead of leaving it attached to a backend but unknown to the proxy.
            warn!(
                "Player '{}' logged in again; disconnecting the previous connection",
                self.player.username
            );
            let _ = previous.action_tx.send(PlayerAction::Disconnect(
                "You logged in from another location".to_string(),
            ));
        }

        // If shutdown already started while initial backend login was in flight, queue disconnect immediately.
        if !matches!(
            shutdown_rx.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ) {
            let _ = action_tx.send(PlayerAction::Disconnect(
                "Proxy is shutting down.".to_string(),
            ));
        }

        let mut client_state = if self.client_version >= JavaMinecraftVersion::V_1_20_2 {
            ConnectionState::Login
        } else {
            ConnectionState::Play
        };

        loop {
            let tunnel_res = Self::bridge_tunnel(
                &self.player.username,
                &mut client_decoder,
                &mut client_encoder,
                &mut backend_decoder,
                &mut backend_encoder,
                self.max_packets_per_sec,
                self.client_version,
                &mut client_state,
                &mut action_rx,
                &action_tx,
                self.command_dispatcher.clone(),
                self.proxy_config.clone(),
                self.session_manager.clone(),
                self.plugin_manager.clone(),
                self.player.id,
                current_server_name.clone(),
            )
            .await;

            let exit = match tunnel_res {
                Ok(exit) => exit,
                Err(e) => {
                    warn!(
                        "Bridge tunnel error for player '{}': {}",
                        self.player.username, e
                    );
                    TunnelExit::BackendDisconnected {
                        reason: Some(e.to_string()),
                    }
                }
            };

            match exit {
                TunnelExit::ClientDisconnected => {
                    debug!(
                        "Player '{}' disconnected from client side",
                        self.player.username
                    );
                    break;
                }
                TunnelExit::Transfer { host, port } => {
                    let transfer = CTransfer::new(&host, VarInt(port as i32));
                    if let Ok(bytes) =
                        packet_ids::TRANSFER.serialize(&transfer, &self.client_version)
                    {
                        let _ = client_encoder.queue(&bytes);
                        let _ = client_encoder.flush().await;
                    }
                    info!(
                        "Transferring player '{}' to {}:{}",
                        self.player.username, host, port
                    );
                    break;
                }
                TunnelExit::ProxyDisconnected { reason } => {
                    info!(
                        "Disconnecting player '{}' from proxy: {}",
                        self.player.username,
                        crate::console::format_console_text(&reason)
                    );
                    match client_state {
                        ConnectionState::Play => {
                            Self::disconnect_client(
                                &mut client_encoder,
                                self.client_version,
                                false,
                                &reason,
                            )
                            .await;
                        }
                        ConnectionState::Config => {
                            Self::disconnect_client(
                                &mut client_encoder,
                                self.client_version,
                                true,
                                &reason,
                            )
                            .await;
                        }
                        _ => {
                            let _ = client_encoder.flush().await;
                        }
                    }
                    break;
                }
                TunnelExit::Connect { server_name } => {
                    info!(
                        "Switching player '{}' to backend server '{}'...",
                        self.player.username, server_name
                    );

                    let mut connect_event = ServerConnectEvent {
                        uuid: self.player.id.to_string(),
                        username: self.player.username.clone(),
                        current_server: Some(current_server_name.clone()),
                        target_server: server_name.clone(),
                        cancelled: false,
                        cancel_reason: None,
                    };
                    self.plugin_manager
                        .fire_server_connect(&mut connect_event)
                        .await;
                    if connect_event.cancelled {
                        let reason = connect_event
                            .cancel_reason
                            .as_deref()
                            .unwrap_or("Server switch cancelled by plugin");
                        let msg = crate::console::legacy_component(format!("§c{reason}"));
                        let chat_msg = CSystemChatMessage::new(&msg, false);
                        if let Ok(bytes) =
                            packet_ids::SYSTEM_CHAT.serialize(&chat_msg, &self.client_version)
                        {
                            let _ = client_encoder.queue(&bytes);
                            let _ = client_encoder.flush().await;
                        }
                        continue;
                    }
                    let server_name = connect_event.target_server;

                    let target_config = match self.proxy_config.servers.get(&server_name) {
                        Some(cfg) => cfg.clone(),
                        None => {
                            let msg = TextComponent::text(format!(
                                "Server '{}' does not exist.",
                                server_name
                            ));
                            let chat_msg = CSystemChatMessage::new(&msg, false);
                            if let Ok(bytes) =
                                packet_ids::SYSTEM_CHAT.serialize(&chat_msg, &self.client_version)
                            {
                                let _ = client_encoder.queue(&bytes);
                                let _ = client_encoder.flush().await;
                            }
                            break;
                        }
                    };

                    match self.login_backend(&server_name, &target_config).await {
                        Ok((new_dec, mut new_enc, _)) => {
                            if let Err(e) = self
                                .reconfigure_client(
                                    &server_name,
                                    &mut client_decoder,
                                    &mut client_encoder,
                                    &mut new_enc,
                                    &mut client_state,
                                )
                                .await
                            {
                                warn!(
                                    "Failed to switch player '{}' to '{}': {}",
                                    self.player.username, server_name, e
                                );
                                break;
                            }
                            backend_decoder = new_dec;
                            backend_encoder = new_enc;
                            current_server_name = server_name.clone();
                            self.session_manager
                                .update_server(&self.player.username, &current_server_name);
                            info!(
                                "Player '{}' successfully switched to '{}'",
                                self.player.username, current_server_name
                            );
                            let connected_event = ServerConnectedEvent {
                                uuid: self.player.id.to_string(),
                                username: self.player.username.clone(),
                                server_name: current_server_name.clone(),
                            };
                            self.plugin_manager
                                .fire_server_connected(&connected_event)
                                .await;
                        }
                        Err(e) => {
                            warn!(
                                "Failed to switch player '{}' to '{}': {}",
                                self.player.username, server_name, e
                            );
                            let msg = crate::console::legacy_component(format!(
                                "§cFailed to connect to server '{server_name}': {e}"
                            ));
                            let chat_msg = CSystemChatMessage::new(&msg, false);
                            if let Ok(bytes) =
                                packet_ids::SYSTEM_CHAT.serialize(&chat_msg, &self.client_version)
                            {
                                let _ = client_encoder.queue(&bytes);
                                let _ = client_encoder.flush().await;
                            }

                            let can_fallback = self
                                .fallback_server
                                .as_ref()
                                .is_some_and(|(fb_name, _)| fb_name != &server_name);

                            if can_fallback {
                                let (fb_name, fb_cfg) = self.fallback_server.as_ref().unwrap();
                                match self.login_backend(fb_name, fb_cfg).await {
                                    Ok((new_dec, mut new_enc, _)) => {
                                        if self
                                            .reconfigure_client(
                                                fb_name,
                                                &mut client_decoder,
                                                &mut client_encoder,
                                                &mut new_enc,
                                                &mut client_state,
                                            )
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                        backend_decoder = new_dec;
                                        backend_encoder = new_enc;
                                        current_server_name = fb_name.clone();
                                        self.session_manager.update_server(
                                            &self.player.username,
                                            &current_server_name,
                                        );
                                    }
                                    Err(_) => {
                                        let kick_reason = format!(
                                            "Lost connection to '{}' and fallback unavailable",
                                            current_server_name
                                        );
                                        Self::disconnect_client(
                                            &mut client_encoder,
                                            self.client_version,
                                            false,
                                            &kick_reason,
                                        )
                                        .await;
                                        break;
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                    }
                }
                TunnelExit::BackendDisconnected { reason } => {
                    warn!(
                        "Backend server '{}' disconnected player '{}': {:?}",
                        current_server_name, self.player.username, reason
                    );

                    let can_fallback = self
                        .fallback_server
                        .as_ref()
                        .is_some_and(|(fb_name, _)| fb_name != &current_server_name);

                    if can_fallback {
                        let (fb_name, fb_cfg) = self.fallback_server.as_ref().unwrap();
                        let reason_str = reason.as_deref().unwrap_or("Server closed");
                        info!(
                            "Rerouting player '{}' to fallback server '{}' (kicked from '{}': {})",
                            self.player.username,
                            fb_name,
                            current_server_name,
                            crate::console::format_console_text(reason_str)
                        );

                        let notice = crate::console::legacy_component(format!(
                            "§eConnecting to fallback server '{fb_name}'... (§c{reason_str}§e)"
                        ));
                        let chat_msg = CSystemChatMessage::new(&notice, false);
                        if let Ok(bytes) =
                            packet_ids::SYSTEM_CHAT.serialize(&chat_msg, &self.client_version)
                        {
                            let _ = client_encoder.queue(&bytes);
                            let _ = client_encoder.flush().await;
                        }

                        match self.login_backend(fb_name, fb_cfg).await {
                            Ok((new_dec, mut new_enc, _)) => {
                                if let Err(e) = self
                                    .reconfigure_client(
                                        fb_name,
                                        &mut client_decoder,
                                        &mut client_encoder,
                                        &mut new_enc,
                                        &mut client_state,
                                    )
                                    .await
                                {
                                    warn!(
                                        "Failed to connect player '{}' to fallback server '{}': {}",
                                        self.player.username, fb_name, e
                                    );
                                    break;
                                }
                                backend_decoder = new_dec;
                                backend_encoder = new_enc;
                                current_server_name = fb_name.clone();
                                self.session_manager
                                    .update_server(&self.player.username, &current_server_name);
                                info!(
                                    "Player '{}' successfully recovered to fallback '{}'",
                                    self.player.username, current_server_name
                                );
                            }
                            Err(e) => {
                                warn!(
                                    "Failed to connect player '{}' to fallback server '{}': {}",
                                    self.player.username, fb_name, e
                                );
                                let kick_reason = format!(
                                    "Lost connection to '{}' and fallback unavailable: {}",
                                    current_server_name, e
                                );
                                Self::disconnect_client(
                                    &mut client_encoder,
                                    self.client_version,
                                    false,
                                    &kick_reason,
                                )
                                .await;
                                break;
                            }
                        }
                    } else {
                        let reason_str = reason.as_deref().unwrap_or("Lost connection to server");
                        Self::disconnect_client(
                            &mut client_encoder,
                            self.client_version,
                            false,
                            reason_str,
                        )
                        .await;
                        break;
                    }
                }
            }
        }

        let disconnect_event = PlayerDisconnectEvent {
            uuid: self.player.id.to_string(),
            username: self.player.username.clone(),
            last_server: Some(current_server_name.clone()),
        };
        self.plugin_manager
            .fire_player_disconnect(&disconnect_event)
            .await;

        drop(connection_guard);
        info!(
            "Player '{}' disconnected from proxy. Online players: {}",
            self.player.username,
            self.online_players.load(Ordering::Relaxed)
        );

        Ok(())
    }

    async fn reconfigure_client<R, W, W2>(
        &self,
        server_name: &str,
        client_decoder: &mut PacketReader<R>,
        client_encoder: &mut PacketWriter<W>,
        backend_encoder: &mut PacketWriter<W2>,
        client_state: &mut ConnectionState,
    ) -> Result<(), BridgeError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
        W2: AsyncWrite + Unpin,
    {
        if self.client_version < JavaMinecraftVersion::V_1_20_2
            || *client_state == ConnectionState::Login
        {
            return Ok(());
        }

        if *client_state == ConnectionState::Play {
            let bytes = packet_ids::START_CONFIGURATION
                .serialize(&CStartConfiguration, &self.client_version)
                .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
            client_encoder
                .queue(&bytes)
                .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
            client_encoder
                .flush()
                .await
                .map_err(|e| BridgeError::EncodeError(e.to_string()))?;

            let ack_id = packet_ids::CONFIGURATION_ACK.get(self.client_version);
            let wait = Duration::from_secs(self.network_config.backend_login_timeout_secs);
            let wait_for_ack = async {
                loop {
                    let packet = client_decoder
                        .read_packet()
                        .await
                        .map_err(|e| BridgeError::DecodeError(e.to_string()))?;
                    if Some(packet.id) == ack_id {
                        return Ok::<(), BridgeError>(());
                    }
                }
            };
            timeout(wait, wait_for_ack)
                .await
                .map_err(|_| BridgeError::LoginTimeout(server_name.to_string()))??;
        }

        let mut login_ack = Vec::with_capacity(1);
        let _ = VarInt(SLoginAcknowledged::to_id(self.client_version)).encode(&mut login_ack);
        backend_encoder
            .queue(&login_ack)
            .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
        backend_encoder
            .flush()
            .await
            .map_err(|e| BridgeError::EncodeError(e.to_string()))?;

        *client_state = ConnectionState::Config;
        Ok(())
    }

    /// Helper to send formatted disconnect packet to client in either play or configuration state
    async fn disconnect_client<W: AsyncWrite + Unpin>(
        encoder: &mut PacketWriter<W>,
        version: JavaMinecraftVersion,
        is_config_state: bool,
        reason: &str,
    ) {
        if is_config_state {
            let json_reason = format!(
                r#"{{"text":"[Vine Proxy] {}","color":"red"}}"#,
                reason.replace('"', "\\\"")
            );
            let pkt = CConfigDisconnect::new(&json_reason);
            if let Ok(bytes) = packet_ids::CONFIG_DISCONNECT.serialize(&pkt, &version) {
                let _ = encoder.queue(&bytes);
                let _ = encoder.flush().await;
            }
        } else {
            let kick_reason = crate::console::legacy_component(reason);
            let pkt = CPlayDisconnect::new(&kick_reason);
            if let Ok(bytes) = packet_ids::DISCONNECT.serialize(&pkt, &version) {
                let _ = encoder.queue(&bytes);
                let _ = encoder.flush().await;
            }
        }
    }
}

/// Releases a connection's share of proxy state when dropped: the online-player counter and
/// the session entry. Doing this in `Drop` keeps the books right on panics and cancellation.
struct ConnectionGuard {
    online_players: Arc<AtomicUsize>,
    session_manager: Arc<SessionManager>,
    username: String,
    action_tx: Option<tokio::sync::mpsc::UnboundedSender<PlayerAction>>,
}

impl ConnectionGuard {
    fn new(
        online_players: Arc<AtomicUsize>,
        session_manager: Arc<SessionManager>,
        username: String,
    ) -> Self {
        online_players.fetch_add(1, Ordering::Relaxed);
        Self {
            online_players,
            session_manager,
            username,
            action_tx: None,
        }
    }

    /// Records the sender identifying this connection's registered session.
    fn attach_session(&mut self, action_tx: tokio::sync::mpsc::UnboundedSender<PlayerAction>) {
        self.action_tx = Some(action_tx);
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some(action_tx) = &self.action_tx {
            // Only removes the session if it still belongs to this connection.
            self.session_manager
                .unregister_connection(&self.username, action_tx);
        }
        self.online_players.fetch_sub(1, Ordering::Relaxed);
    }
}

fn is_bungeecord_message(mut payload: &[u8]) -> bool {
    matches!(
        payload.get_str_borrowed(),
        Ok("BungeeCord" | "bungeecord:main")
    )
}

/// Max clientbound packets queued per connection before the backend read loop is paused.
const CLIENT_QUEUE_CAPACITY: usize = 1024;

enum ToClient {
    Packet(Bytes),
    Frame(Bytes),
}

impl ToClient {
    fn queue_on<W: AsyncWrite + Unpin>(
        &self,
        encoder: &mut PacketWriter<W>,
    ) -> Result<(), crate::protocol::ProtocolError> {
        match self {
            Self::Packet(packet) => encoder.queue(packet),
            Self::Frame(frame) => {
                encoder.queue_frame(frame);
                Ok(())
            }
        }
    }
}

/// Max extra queued packets written before a single flush towards the client.
const CLIENT_WRITE_BATCH_MAX: usize = 64;

impl BackendBridge {
    /// Tunnels packets back and forth between client and backend
    #[allow(clippy::too_many_arguments)]
    async fn bridge_tunnel<R1, W1, R2, W2>(
        username: &str,
        client_decoder: &mut PacketReader<R1>,
        client_encoder: &mut PacketWriter<W1>,
        backend_decoder: &mut PacketReader<R2>,
        backend_encoder: &mut PacketWriter<W2>,
        max_packets_per_sec: u32,
        client_version: JavaMinecraftVersion,
        client_state: &mut ConnectionState,
        action_rx: &mut tokio::sync::mpsc::UnboundedReceiver<PlayerAction>,
        action_tx: &tokio::sync::mpsc::UnboundedSender<PlayerAction>,
        command_dispatcher: Arc<CommandDispatcher>,
        proxy_config: Arc<Config>,
        session_manager: Arc<SessionManager>,
        plugin_manager: Arc<PluginManager>,
        player_uuid: uuid::Uuid,
        current_server_name: String,
    ) -> Result<TunnelExit, BridgeError>
    where
        R1: AsyncRead + Unpin,
        W1: AsyncWrite + Unpin,
        R2: AsyncRead + Unpin,
        W2: AsyncWrite + Unpin,
    {
        let mut client_rate_limiter = PacketRateLimiter::new(max_packets_per_sec);
        let login_ack_id = SLoginAcknowledged::to_id(client_version);
        let config_client_info_id = packet_ids::CONFIG_CLIENT_INFORMATION.get(client_version);
        let config_plugin_msg_id = packet_ids::CONFIG_CUSTOM_PAYLOAD.get(client_version);
        let config_finish_ack_id = packet_ids::CONFIG_FINISH_ACK.get(client_version);
        let play_config_ack_id = packet_ids::CONFIGURATION_ACK.get(client_version);
        let play_client_info_id = packet_ids::CLIENT_INFORMATION.get(client_version);
        let chat_command_id = packet_ids::CHAT_COMMAND.get(client_version);
        let chat_message_id = packet_ids::CHAT_MESSAGE.get(client_version);
        let custom_payload_id = packet_ids::SERVERBOUND_CUSTOM_PAYLOAD.get(client_version);
        let command_suggestion_id = packet_ids::COMMAND_SUGGESTION.get(client_version);
        let command_suggestions_clientbound_id =
            packet_ids::COMMAND_SUGGESTIONS.get(client_version);
        let commands_packet_id = packet_ids::COMMANDS.get(client_version);
        let play_disconnect_id = packet_ids::DISCONNECT.get(client_version);
        let passthrough = backend_decoder.compression() == client_encoder.compression_threshold();
        let pass_on = |id: i32| {
            passthrough
                && Some(id) != play_disconnect_id
                && Some(id) != command_suggestions_clientbound_id
                && Some(id) != commands_packet_id
        };

        let pending_suggestions: Arc<
            tokio::sync::Mutex<std::collections::HashMap<i32, PendingSuggestion>>,
        > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));

        // Bounded so a slow or stalled client applies backpressure to the backend read loop
        // instead of letting the queue grow without limit. Only `backend_to_client` waits for
        // room; proxy-originated extras (chat, suggestions) use `try_send` and are dropped for a
        // client that is not draining, so a stalled client can still be kicked via `action_loop`.
        let (client_tx, mut client_rx) =
            tokio::sync::mpsc::channel::<ToClient>(CLIENT_QUEUE_CAPACITY);

        let client_writer = async {
            while let Some(packet) = client_rx.recv().await {
                if let Err(e) = packet.queue_on(client_encoder) {
                    debug!("Client write failed for '{}': {:?}", username, e);
                    return TunnelExit::ClientDisconnected;
                }
                // Coalesce packets that are already queued into one flush (one syscall / TCP
                // segment instead of one per packet). No timer: nothing waits for more data.
                for _ in 0..CLIENT_WRITE_BATCH_MAX {
                    match client_rx.try_recv() {
                        Ok(more) => {
                            if let Err(e) = more.queue_on(client_encoder) {
                                debug!("Client write failed for '{}': {:?}", username, e);
                                return TunnelExit::ClientDisconnected;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if let Err(e) = client_encoder.flush().await {
                    debug!("Client flush failed for '{}': {:?}", username, e);
                    return TunnelExit::ClientDisconnected;
                }
            }
            TunnelExit::ClientDisconnected
        };

        let client_to_backend = async {
            let max_packet_size = proxy_config.security.max_packet_size;
            loop {
                match client_decoder.read_packet().await {
                    Ok(raw_packet) => {
                        if max_packet_size > 0
                            && !crate::security::Sanitizer::is_valid_packet_size(
                                raw_packet.payload.len(),
                                max_packet_size,
                            )
                        {
                            warn!(
                                "Player '{}' sent oversized packet ({} bytes > max {} bytes)",
                                username,
                                raw_packet.payload.len(),
                                max_packet_size
                            );
                            return TunnelExit::ClientDisconnected;
                        }

                        if !client_rate_limiter.record_packet() {
                            warn!(
                                "Player '{}' exceeded packet rate limit (flood protection kicked in)",
                                username
                            );
                            return TunnelExit::ClientDisconnected;
                        }

                        match *client_state {
                            ConnectionState::Login => {
                                if client_version >= JavaMinecraftVersion::V_1_20_2
                                    && raw_packet.id == login_ack_id
                                {
                                    *client_state = ConnectionState::Config;
                                }
                            }
                            ConnectionState::Config => {
                                if Some(raw_packet.id) == config_client_info_id {
                                    let mut payload = &raw_packet.payload[..];
                                    if let Ok(info) = SClientInformationConfig::read(
                                        &mut payload,
                                        &client_version,
                                    ) {
                                        session_manager.update_client_settings(
                                            username,
                                            info.locale.to_string(),
                                            info.view_distance.max(0) as u8,
                                        );
                                    }
                                } else if Some(raw_packet.id) == config_plugin_msg_id {
                                    if is_bungeecord_message(&raw_packet.payload) {
                                        continue;
                                    }
                                    let mut payload = &raw_packet.payload[..];
                                    if let Ok(plugin_msg) =
                                        SPluginMessage::read(&mut payload, &client_version)
                                        && (plugin_msg.channel == "minecraft:brand"
                                            || plugin_msg.channel == "MC|Brand")
                                    {
                                        let mut brand_slice = plugin_msg.data;
                                        if let Ok(brand) = brand_slice.get_str_bounded_borrowed(256)
                                        {
                                            session_manager
                                                .update_client_brand(username, brand.to_string());
                                        }
                                    }
                                } else if Some(raw_packet.id) == config_finish_ack_id {
                                    *client_state = ConnectionState::Play;
                                }
                            }
                            _ => {
                                if client_version >= JavaMinecraftVersion::V_1_20_2
                                    && Some(raw_packet.id) == play_config_ack_id
                                {
                                    *client_state = ConnectionState::Config;
                                } else {
                                    if Some(raw_packet.id) == play_client_info_id {
                                        let mut payload = &raw_packet.payload[..];
                                        if let Ok(info) = SClientInformationPlay::read(
                                            &mut payload,
                                            &client_version,
                                        ) {
                                            session_manager.update_client_settings(
                                                username,
                                                info.locale.to_string(),
                                                info.view_distance.max(0) as u8,
                                            );
                                        }
                                    }

                                    let mut payload = &raw_packet.payload[..];
                                    let command = if Some(raw_packet.id) == chat_command_id {
                                        SChatCommand::read(&mut payload, &client_version)
                                            .ok()
                                            .map(|packet| packet.command)
                                    } else if Some(raw_packet.id) == chat_message_id
                                        && client_version < JavaMinecraftVersion::V_1_19
                                    {
                                        SChatMessage::read(&mut payload, &client_version)
                                            .ok()
                                            .and_then(|packet| packet.message.strip_prefix('/'))
                                    } else {
                                        None
                                    };

                                    if let Some(cmd_text) = command {
                                        let mut cmd_event = PlayerCommandEvent {
                                            uuid: player_uuid.to_string(),
                                            username: username.to_string(),
                                            command: cmd_text.to_string(),
                                            cancelled: false,
                                        };
                                        plugin_manager.fire_player_command(&mut cmd_event).await;
                                        if cmd_event.cancelled {
                                            continue;
                                        }

                                        let first_word = cmd_event
                                            .command
                                            .split_whitespace()
                                            .next()
                                            .unwrap_or(&cmd_event.command);
                                        if command_dispatcher.has_command(first_word) {
                                            let source = ProxyCommandSource {
                                                sender: CommandSender::Player {
                                                    username: username.to_string(),
                                                    action_tx: action_tx.clone(),
                                                },
                                                config: proxy_config.clone(),
                                                session_manager: session_manager.clone(),
                                            };
                                            command_dispatcher
                                                .handle_command(&source, &cmd_event.command);
                                            continue;
                                        }
                                    }

                                    if Some(raw_packet.id) == chat_message_id && command.is_none() {
                                        let mut payload = &raw_packet.payload[..];
                                        if let Ok(chat_msg) =
                                            SChatMessage::read(&mut payload, &client_version)
                                        {
                                            let mut chat_event = PlayerChatEvent {
                                                uuid: player_uuid.to_string(),
                                                username: username.to_string(),
                                                message: chat_msg.message.to_string(),
                                                cancelled: false,
                                            };
                                            plugin_manager.fire_player_chat(&mut chat_event).await;
                                            if chat_event.cancelled {
                                                continue;
                                            }
                                        }
                                    }

                                    if Some(raw_packet.id) == custom_payload_id {
                                        if is_bungeecord_message(&raw_packet.payload) {
                                            continue;
                                        }
                                        let mut payload = &raw_packet.payload[..];
                                        if let Ok(custom_payload) =
                                            SCustomPayload::read(&mut payload, &client_version)
                                        {
                                            let is_1_7 =
                                                client_version < JavaMinecraftVersion::V_1_8;
                                            let data = if is_1_7 {
                                                custom_payload.data.get(2..).unwrap_or_default()
                                            } else {
                                                custom_payload.data
                                            };

                                            if custom_payload.channel == "minecraft:brand"
                                                || custom_payload.channel == "MC|Brand"
                                            {
                                                let mut brand_slice = data;
                                                let brand = if is_1_7 {
                                                    std::str::from_utf8(data)
                                                        .ok()
                                                        .filter(|brand| brand.len() <= 256)
                                                } else {
                                                    brand_slice.get_str_bounded_borrowed(256).ok()
                                                };
                                                if let Some(brand) = brand {
                                                    session_manager.update_client_brand(
                                                        username,
                                                        brand.to_string(),
                                                    );
                                                }
                                            }

                                            let mut msg_event = PluginMessageEvent {
                                                channel: custom_payload.channel.to_string(),
                                                data: data.to_vec(),
                                                player_uuid: Some(player_uuid.to_string()),
                                                server_name: Some(current_server_name.clone()),
                                                cancelled: false,
                                            };
                                            plugin_manager
                                                .fire_plugin_message(&mut msg_event)
                                                .await;
                                            if msg_event.cancelled {
                                                continue;
                                            }
                                        }
                                    }

                                    if Some(raw_packet.id) == command_suggestion_id {
                                        let mut payload = &raw_packet.payload[..];
                                        if let Ok(suggestion_req) =
                                            SCommandSuggestion::read(&mut payload, &client_version)
                                        {
                                            let raw_cmd = &suggestion_req.command;
                                            let clean_cmd =
                                                raw_cmd.strip_prefix('/').unwrap_or(raw_cmd);
                                            let first_word = clean_cmd
                                                .split_whitespace()
                                                .next()
                                                .unwrap_or(clean_cmd);
                                            let source = ProxyCommandSource {
                                                sender: CommandSender::Player {
                                                    username: username.to_string(),
                                                    action_tx: action_tx.clone(),
                                                },
                                                config: proxy_config.clone(),
                                                session_manager: session_manager.clone(),
                                            };

                                            // 1. Arguments to a proxy command (contains a space, e.g. "/server ", "/send ")
                                            if clean_cmd.contains(' ')
                                                && command_dispatcher.has_command(first_word)
                                            {
                                                let suggestions = command_dispatcher
                                                    .suggest_with_range(clean_cmd, &source);
                                                let offset =
                                                    if raw_cmd.starts_with('/') { 1 } else { 0 };
                                                let matches: Box<[pumpkin_protocol::java::client::play::CommandSuggestion]> = suggestions
                                                    .suggestions
                                                    .into_iter()
                                                    .map(|s| pumpkin_protocol::java::client::play::CommandSuggestion {
                                                        suggestion: s.text.cached_text().clone(),
                                                        tooltip: s.tooltip,
                                                    })
                                                    .collect();
                                                let resp = CCommandSuggestions::new(
                                                    suggestion_req.id,
                                                    VarInt(
                                                        (suggestions.range.start + offset) as i32,
                                                    ),
                                                    VarInt(suggestions.range.len() as i32),
                                                    matches,
                                                );
                                                if let Ok(bytes) = packet_ids::COMMAND_SUGGESTIONS
                                                    .serialize(&resp, &client_version)
                                                {
                                                    let _ =
                                                        client_tx.try_send(ToClient::Packet(bytes));
                                                }
                                                continue;
                                            }

                                            // 2. Root command name completion (no space, e.g. "/", "/s", "/ser", "/server")
                                            if !clean_cmd.contains(' ') {
                                                let clean_lower = clean_cmd.to_ascii_lowercase();
                                                let permitted = command_dispatcher
                                                    .get_all_permitted_commands(&source);
                                                let proxy_matches: Vec<(String, Option<String>)> =
                                                    permitted
                                                        .into_iter()
                                                        .filter(|(cmd_name, _)| {
                                                            cmd_name.starts_with(&clean_lower)
                                                        })
                                                        .map(|(cmd_name, description)| {
                                                            (
                                                                cmd_name.to_string(),
                                                                Some(description.to_string()),
                                                            )
                                                        })
                                                        .collect();

                                                if !proxy_matches.is_empty() {
                                                    let offset = if raw_cmd.starts_with('/') {
                                                        1
                                                    } else {
                                                        0
                                                    };
                                                    let req_id = suggestion_req.id.0;

                                                    pending_suggestions.lock().await.insert(
                                                        req_id,
                                                        PendingSuggestion {
                                                            clean_cmd: clean_cmd.to_string(),
                                                            offset,
                                                            proxy_matches,
                                                        },
                                                    );

                                                    let pending_ref = pending_suggestions.clone();
                                                    let client_tx_clone = client_tx.clone();
                                                    let cv = client_version;
                                                    tokio::spawn(async move {
                                                        tokio::time::sleep(Duration::from_millis(
                                                            200,
                                                        ))
                                                        .await;
                                                        if let Some(pending) =
                                                            pending_ref.lock().await.remove(&req_id)
                                                        {
                                                            let suggestions: Vec<pumpkin_protocol::java::client::play::CommandSuggestion> = pending
                                                                .proxy_matches
                                                                .into_iter()
                                                                .map(|(cmd, tip)| pumpkin_protocol::java::client::play::CommandSuggestion {
                                                                    suggestion: cmd,
                                                                    tooltip: tip.map(TextComponent::text),
                                                                })
                                                                .collect();
                                                            let resp = CCommandSuggestions::new(
                                                                VarInt(req_id),
                                                                VarInt(pending.offset as i32),
                                                                VarInt(
                                                                    pending.clean_cmd.len() as i32
                                                                ),
                                                                suggestions.into_boxed_slice(),
                                                            );
                                                            if let Ok(bytes) =
                                                                packet_ids::COMMAND_SUGGESTIONS
                                                                    .serialize(&resp, &cv)
                                                            {
                                                                let _ = client_tx_clone.try_send(
                                                                    ToClient::Packet(bytes),
                                                                );
                                                            }
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        let mut full_packet = Vec::with_capacity(5 + raw_packet.payload.len());
                        let _ = VarInt(raw_packet.id).encode(&mut full_packet);
                        full_packet.extend_from_slice(&raw_packet.payload);

                        if let Err(e) = backend_encoder.queue(&full_packet) {
                            debug!("Backend write failed for '{}': {:?}", username, e);
                            return TunnelExit::BackendDisconnected { reason: None };
                        }
                        if let Err(e) = backend_encoder.flush().await {
                            debug!("Backend flush failed for '{}': {:?}", username, e);
                            return TunnelExit::BackendDisconnected { reason: None };
                        }
                    }
                    Err(e) => {
                        debug!("Client '{}' stream ended: {:?}", username, e);
                        return TunnelExit::ClientDisconnected;
                    }
                }
            }
        };

        let backend_to_client = async {
            loop {
                match backend_decoder.read_frame(&pass_on).await {
                    Ok(Frame::Raw(frame)) => {
                        if client_tx.send(ToClient::Frame(frame)).await.is_err() {
                            return TunnelExit::ClientDisconnected;
                        }
                    }
                    Ok(Frame::Packet(raw_packet)) => {
                        if Some(raw_packet.id) == play_disconnect_id {
                            let mut cur = &raw_packet.payload[..];
                            let reason = cur
                                .get_component(&client_version)
                                .map(|c| {
                                    c.to_legacy_string(pumpkin_util::translation::Locale::EnUs)
                                })
                                .ok()
                                .or_else(|| {
                                    let s =
                                        String::from_utf8_lossy(&raw_packet.payload).to_string();
                                    if s.is_empty() { None } else { Some(s) }
                                });
                            return TunnelExit::BackendDisconnected { reason };
                        }

                        if Some(raw_packet.id) == command_suggestions_clientbound_id {
                            let mut cur = &raw_packet.payload[..];
                            if let Ok((id, start, length, mut backend_matches)) =
                                decode_backend_suggestions(&mut cur, &client_version)
                                && let Some(pending) =
                                    pending_suggestions.lock().await.remove(&id.0)
                            {
                                for (cmd_name, tooltip) in pending.proxy_matches {
                                    if !backend_matches
                                        .iter()
                                        .any(|bm| bm.suggestion.eq_ignore_ascii_case(&cmd_name))
                                    {
                                        backend_matches.push(pumpkin_protocol::java::client::play::CommandSuggestion {
                                            suggestion: cmd_name,
                                            tooltip: tooltip.map(TextComponent::text),
                                        });
                                    }
                                }
                                backend_matches.sort_by(|a, b| a.suggestion.cmp(&b.suggestion));

                                let merged = CCommandSuggestions::new(
                                    id,
                                    start,
                                    length,
                                    backend_matches.into_boxed_slice(),
                                );
                                if let Ok(bytes) = packet_ids::COMMAND_SUGGESTIONS
                                    .serialize(&merged, &client_version)
                                {
                                    if client_tx.send(ToClient::Packet(bytes)).await.is_err() {
                                        return TunnelExit::ClientDisconnected;
                                    }
                                    continue;
                                }
                            }
                        }

                        if Some(raw_packet.id) == commands_packet_id {
                            let source = ProxyCommandSource {
                                sender: CommandSender::Player {
                                    username: username.to_string(),
                                    action_tx: action_tx.clone(),
                                },
                                config: proxy_config.clone(),
                                session_manager: session_manager.clone(),
                            };
                            let permitted = command_dispatcher.get_all_permitted_commands(&source);
                            let permitted_refs: Vec<(&str, &str)> = permitted
                                .iter()
                                .map(|(k, v)| (k.as_str(), v.as_str()))
                                .collect();

                            if let Some(modified_payload) = inject_proxy_commands(
                                &raw_packet.payload,
                                &client_version,
                                &permitted_refs,
                            ) {
                                let mut full_packet =
                                    Vec::with_capacity(5 + modified_payload.len());
                                let _ = VarInt(raw_packet.id).encode(&mut full_packet);
                                full_packet.extend_from_slice(&modified_payload);

                                if client_tx
                                    .send(ToClient::Packet(full_packet.into()))
                                    .await
                                    .is_err()
                                {
                                    return TunnelExit::ClientDisconnected;
                                }
                                continue;
                            }
                        }

                        let mut full_packet = Vec::with_capacity(5 + raw_packet.payload.len());
                        let _ = VarInt(raw_packet.id).encode(&mut full_packet);
                        full_packet.extend_from_slice(&raw_packet.payload);

                        if client_tx
                            .send(ToClient::Packet(full_packet.into()))
                            .await
                            .is_err()
                        {
                            return TunnelExit::ClientDisconnected;
                        }
                    }
                    Err(e) => {
                        debug!("Backend stream ended for '{}': {:?}", username, e);
                        return TunnelExit::BackendDisconnected {
                            reason: Some(e.to_string()),
                        };
                    }
                }
            }
        };

        let action_loop = async {
            while let Some(action) = action_rx.recv().await {
                match action {
                    PlayerAction::Connect { server_name } => {
                        return TunnelExit::Connect { server_name };
                    }
                    PlayerAction::Transfer { host, port } => {
                        return TunnelExit::Transfer { host, port };
                    }
                    PlayerAction::Message(text_comp) => {
                        let chat_msg = CSystemChatMessage::new(&text_comp, false);
                        if let Ok(bytes) =
                            packet_ids::SYSTEM_CHAT.serialize(&chat_msg, &client_version)
                        {
                            let _ = client_tx.try_send(ToClient::Packet(bytes));
                        }
                    }
                    PlayerAction::Disconnect(reason) => {
                        return TunnelExit::ProxyDisconnected { reason };
                    }
                    PlayerAction::PluginMessage { channel, data } => {
                        let custom_payload =
                            pumpkin_protocol::java::client::play::CCustomPayload::new(
                                &channel, &data,
                            );
                        if let Ok(bytes) = packet_ids::CLIENTBOUND_CUSTOM_PAYLOAD
                            .serialize(&custom_payload, &client_version)
                        {
                            let _ = client_tx.try_send(ToClient::Packet(bytes));
                        }
                    }
                }
            }
            TunnelExit::ClientDisconnected
        };

        let exit = tokio::select! {
            exit = client_to_backend => exit,
            exit = backend_to_client => exit,
            exit = action_loop => exit,
            exit = client_writer => exit,
        };

        Ok(exit)
    }
}
