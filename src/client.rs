use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use crate::protocol::packets::handshake::{Handshake, HandshakeIntent};
use crate::protocol::packets::status::PingRequest;
use crate::protocol::{PacketReader, PacketWriter, ProtocolVersion, decode_packet, encode_packet};
use pumpkin_protocol::codec::var_int::VarInt;
use pumpkin_protocol::java::client::login::{
    CEncryptionRequest, CLoginDisconnect, CSetCompression,
};
use pumpkin_protocol::java::server::login::{SEncryptionResponse, SLoginStart};
use pumpkin_protocol::{ClientPacket, ServerPacket};
use pumpkin_util::version::JavaMinecraftVersion;
use thiserror::Error;
use tokio::io::{BufReader, BufWriter};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::auth::{AuthError, AuthenticatedPlayer, Authenticator, KeyStore};
use crate::backend::{BackendBridge, Router};
use crate::command::CommandDispatcher;
use crate::config::Config;
use crate::network::{ClientReader, ClientWriter, IO_BUFFER_SIZE, PrefixedRead};
use crate::plugin::PluginManager;
use crate::plugin::api::{PlayerLoginEvent, PlayerPreLoginEvent, ProxyPingEvent};
use crate::security::Sanitizer;
use crate::session::SessionManager;
use crate::status::StatusHandler;

#[derive(Error, Debug)]
pub enum ClientError {
    #[error("Client IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Protocol decode error: {0}")]
    DecodeError(String),
    #[error("Protocol encode error: {0}")]
    EncodeError(String),
    #[error("Authentication failed: {0}")]
    AuthError(String),
    #[error("Bridge error: {0}")]
    BridgeError(#[from] crate::backend::BridgeError),
    #[error("Connection timed out")]
    Timeout,
}

pub struct ClientHandler {
    peer_addr: SocketAddr,
    config: Arc<Config>,
    keystore: Arc<KeyStore>,
    authenticator: Arc<Authenticator>,
    status_handler: Arc<StatusHandler>,
    router: Arc<Router>,
    online_players: Arc<AtomicUsize>,
    session_manager: Arc<SessionManager>,
    command_dispatcher: Arc<CommandDispatcher>,
    plugin_manager: Arc<PluginManager>,
}

impl ClientHandler {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        peer_addr: SocketAddr,
        config: Arc<Config>,
        keystore: Arc<KeyStore>,
        authenticator: Arc<Authenticator>,
        status_handler: Arc<StatusHandler>,
        router: Arc<Router>,
        online_players: Arc<AtomicUsize>,
        session_manager: Arc<SessionManager>,
        command_dispatcher: Arc<CommandDispatcher>,
        plugin_manager: Arc<PluginManager>,
    ) -> Self {
        Self {
            peer_addr,
            config,
            keystore,
            authenticator,
            status_handler,
            router,
            online_players,
            session_manager,
            command_dispatcher,
            plugin_manager,
        }
    }

    pub async fn handle(
        self,
        stream: TcpStream,
        leftover_bytes: Vec<u8>,
        mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
    ) -> Result<(), ClientError> {
        let (read_half, write_half) = stream.into_split();
        let reader =
            BufReader::with_capacity(IO_BUFFER_SIZE, PrefixedRead::new(read_half, leftover_bytes));
        let mut decoder = PacketReader::new(reader);
        let mut encoder = PacketWriter::new(BufWriter::with_capacity(IO_BUFFER_SIZE, write_half));

        let handshake_timeout =
            Duration::from_secs(self.config.network.client_handshake_timeout_secs);
        let raw_handshake = tokio::select! {
            biased;
            _ = shutdown_rx.recv() => return Ok(()),
            res = timeout(handshake_timeout, decoder.read_packet()) => res,
        }
        .map_err(|_| ClientError::Timeout)?
        .map_err(|e| ClientError::DecodeError(e.to_string()))?;

        let handshake: Handshake = decode_packet(&raw_handshake.payload, ProtocolVersion::V1_8)
            .map_err(|e| ClientError::DecodeError(e.to_string()))?;

        let client_protocol = handshake.protocol_version as u32;
        let client_version = JavaMinecraftVersion::from_protocol(client_protocol);
        let raw_host = &handshake.server_address;
        let clean_host = Sanitizer::sanitize_host(raw_host);

        debug!(
            "[{}] Handshake: protocol={}, resolved_version={:?}, host='{}', intent={:?}",
            self.peer_addr, client_protocol, client_version, clean_host, handshake.intent
        );

        match handshake.intent {
            HandshakeIntent::Status => {
                if self.config.network.log_pings {
                    info!(
                        "[{}] Status ping: protocol={}, version={:?}, host='{}'",
                        self.peer_addr, client_protocol, client_version, clean_host
                    );
                }
                tokio::select! {
                    biased;
                    _ = shutdown_rx.recv() => Ok(()),
                    res = self.handle_status(&mut decoder, &mut encoder, client_version, &clean_host) => res,
                }
            }
            HandshakeIntent::Login => {
                self.handle_login(
                    decoder,
                    encoder,
                    client_version,
                    clean_host,
                    self.peer_addr.ip(),
                    shutdown_rx,
                )
                .await
            }
            HandshakeIntent::Transfer => {
                debug!("[{}] Transfers are not supported", self.peer_addr);
                Ok(())
            }
        }
    }

    async fn handle_status(
        &self,
        decoder: &mut PacketReader<ClientReader>,
        encoder: &mut PacketWriter<ClientWriter>,
        client_version: JavaMinecraftVersion,
        virtual_host: &str,
    ) -> Result<(), ClientError> {
        let status_timeout = Duration::from_secs(self.config.network.client_status_timeout_secs);
        let protocol = ProtocolVersion(client_version.protocol_version() as u32);

        let raw_status = timeout(status_timeout, decoder.read_packet())
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|e| ClientError::DecodeError(e.to_string()))?;

        if raw_status.id == 0x00 {
            let initial_motd = self.status_handler.resolve_motd_text(Some(virtual_host));
            let initial_online = self
                .online_players
                .load(std::sync::atomic::Ordering::Relaxed) as u32;
            let mut ping_event = ProxyPingEvent {
                client_ip: self.peer_addr.ip().to_string(),
                protocol_version: client_version.protocol_version() as u32,
                virtual_host: virtual_host.to_string(),
                motd: initial_motd,
                max_players: self.config.motd.max_players,
                online_players: initial_online,
                version_name: self.config.motd.version_name.clone(),
            };
            self.plugin_manager.fire_proxy_ping(&mut ping_event).await;

            let status_pkt = self.status_handler.create_custom_status_packet(
                client_version,
                &ping_event.motd,
                ping_event.max_players,
                ping_event.online_players,
                &ping_event.version_name,
                Some(virtual_host),
            );
            let status_bytes = encode_packet(&status_pkt, protocol)
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;
            encoder
                .queue(&status_bytes)
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;
            encoder
                .flush()
                .await
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;
        }

        if let Ok(Ok(raw_ping)) = timeout(status_timeout, decoder.read_packet()).await
            && raw_ping.id == 0x01
            && let Ok(ping) = decode_packet::<PingRequest>(&raw_ping.payload, protocol)
        {
            let pong_pkt = StatusHandler::create_pong_packet(ping.payload);
            let pong_bytes = encode_packet(&pong_pkt, protocol)
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;
            let _ = encoder.queue(&pong_bytes);
            let _ = encoder.flush().await;
        }

        Ok(())
    }

    async fn handle_login(
        &self,
        mut decoder: PacketReader<ClientReader>,
        mut encoder: PacketWriter<ClientWriter>,
        client_version: JavaMinecraftVersion,
        virtual_host: String,
        client_ip: IpAddr,
        mut shutdown_rx: tokio::sync::broadcast::Receiver<()>,
    ) -> Result<(), ClientError> {
        let maybe_bridge = tokio::select! {
            biased;
            _ = shutdown_rx.recv() => {
                let _ = Self::kick(&mut encoder, client_version, "Proxy is shutting down.").await;
                return Ok(());
            }
            res = self.authenticate_and_prepare_bridge(
                &mut decoder,
                &mut encoder,
                client_version,
                virtual_host,
                client_ip,
            ) => res?,
        };

        if let Some(bridge) = maybe_bridge {
            bridge.run(decoder, encoder, shutdown_rx).await?;
        }
        Ok(())
    }

    async fn authenticate_and_prepare_bridge(
        &self,
        decoder: &mut PacketReader<ClientReader>,
        encoder: &mut PacketWriter<ClientWriter>,
        client_version: JavaMinecraftVersion,
        virtual_host: String,
        client_ip: IpAddr,
    ) -> Result<Option<BackendBridge>, ClientError> {
        let login_timeout = Duration::from_secs(self.config.network.client_login_timeout_secs);

        let raw_login_start = timeout(login_timeout, decoder.read_packet())
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|e| ClientError::DecodeError(e.to_string()))?;

        let mut login_start_bytes = &raw_login_start.payload[..];
        let login_start = SLoginStart::read(&mut login_start_bytes, &client_version)
            .map_err(|e| ClientError::DecodeError(e.to_string()))?;

        let username = login_start.name.to_string();

        let mut pre_login_event = PlayerPreLoginEvent {
            client_ip: client_ip.to_string(),
            username: username.clone(),
            protocol_version: client_version.protocol_version() as u32,
            virtual_host: virtual_host.clone(),
            cancelled: false,
            cancel_reason: None,
        };
        self.plugin_manager
            .fire_player_pre_login(&mut pre_login_event)
            .await;
        if pre_login_event.cancelled {
            let reason = pre_login_event
                .cancel_reason
                .as_deref()
                .unwrap_or("Connection cancelled by plugin");
            warn!(
                "[{}] Player '{}' pre-login cancelled by plugin: {}",
                self.peer_addr, username, reason
            );
            Self::kick(encoder, client_version, reason).await?;
            return Ok(None);
        }

        if self.config.security.validate_usernames && !Sanitizer::is_valid_username(&username) {
            warn!(
                "[{}] Rejecting invalid username '{}' (failed sanitization)",
                self.peer_addr, username
            );
            Self::kick(
                encoder,
                client_version,
                "Invalid username characters or length (must be 2-16 alphanumeric or _)",
            )
            .await?;
            return Ok(None);
        }

        info!(
            "[{}] Player '{}' initiating login (version: {:?})",
            self.peer_addr, username, client_version
        );

        let authenticated_player = if self.config.server.online_mode {
            if client_version >= JavaMinecraftVersion::V_26_4 {
                warn!(
                    "[{}] Rejecting '{}': online-mode login for {:?} is not supported yet",
                    self.peer_addr, username, client_version
                );
                Self::kick(
                    encoder,
                    client_version,
                    "This proxy does not support your Minecraft version yet.",
                )
                .await?;
                return Ok(None);
            }

            let verify_token: [u8; 4] = rand::random();
            let encryption_request =
                CEncryptionRequest::new(0, "", self.keystore.public_key_der(), &verify_token, true);

            let enc_req_bytes = encryption_request
                .serialize_packet(&client_version)
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;
            encoder
                .queue(&enc_req_bytes)
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;
            encoder
                .flush()
                .await
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;

            let raw_enc_resp = timeout(login_timeout, decoder.read_packet())
                .await
                .map_err(|_| ClientError::Timeout)?
                .map_err(|e| ClientError::DecodeError(e.to_string()))?;

            let mut enc_resp_bytes = &raw_enc_resp.payload[..];
            let enc_resp = SEncryptionResponse::read(&mut enc_resp_bytes, &client_version)
                .map_err(|e| ClientError::DecodeError(e.to_string()))?;
            let SEncryptionResponse::Rsa {
                shared_secret: encrypted_secret,
                verify_token: encrypted_token,
            } = enc_resp
            else {
                return Err(ClientError::DecodeError(
                    "Unexpected key exchange response".to_string(),
                ));
            };

            let decrypted_token = self
                .keystore
                .decrypt(&encrypted_token)
                .map_err(|e| ClientError::AuthError(e.to_string()))?;

            if decrypted_token != verify_token {
                warn!(
                    "[{}] Verify token mismatch for '{}'",
                    self.peer_addr, username
                );
                Self::kick(encoder, client_version, "Failed to verify encryption token").await?;
                return Err(ClientError::AuthError("Token mismatch".to_string()));
            }

            let shared_secret = self
                .keystore
                .decrypt(&encrypted_secret)
                .map_err(|e| ClientError::AuthError(e.to_string()))?;

            if shared_secret.len() != 16 {
                warn!(
                    "[{}] Shared secret has invalid length ({})",
                    self.peer_addr,
                    shared_secret.len()
                );
                Self::kick(encoder, client_version, "Invalid encryption key length").await?;
                return Err(ClientError::AuthError("Invalid key length".to_string()));
            }

            let mut aes_key = [0u8; 16];
            aes_key.copy_from_slice(&shared_secret);

            decoder
                .enable_encryption(&aes_key)
                .map_err(|e| ClientError::DecodeError(e.to_string()))?;
            encoder
                .enable_encryption(&aes_key)
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;

            let server_hash = self.keystore.auth_digest("", &shared_secret);

            let auth_player = match self
                .authenticator
                .authenticate(
                    &username,
                    &server_hash,
                    &client_ip,
                    self.config.server.prevent_proxy_connections,
                )
                .await
            {
                Ok(player) => player,
                Err(e) => {
                    warn!(
                        "[{}] Mojang authentication failed for '{}': {}",
                        self.peer_addr, username, e
                    );
                    let reason = match e {
                        AuthError::NotJoined => "Failed to verify username!",
                        _ => {
                            "Failed to verify username with Mojang session servers! Please try again later."
                        }
                    };
                    Self::kick(encoder, client_version, reason).await?;
                    return Err(ClientError::AuthError(e.to_string()));
                }
            };

            debug!(
                "[{}] Stream encryption enabled for player '{}' ({})",
                self.peer_addr, auth_player.username, auth_player.id
            );

            auth_player
        } else {
            AuthenticatedPlayer::offline(&username)
        };

        let mut login_event = PlayerLoginEvent {
            uuid: authenticated_player.id.to_string(),
            username: authenticated_player.username.clone(),
            client_ip: client_ip.to_string(),
            cancelled: false,
            cancel_reason: None,
        };
        self.plugin_manager
            .fire_player_login(&mut login_event)
            .await;
        if login_event.cancelled {
            let reason = login_event
                .cancel_reason
                .as_deref()
                .unwrap_or("Login cancelled by plugin");
            warn!(
                "[{}] Player '{}' login cancelled by plugin: {}",
                self.peer_addr, authenticated_player.username, reason
            );
            Self::kick(encoder, client_version, reason).await?;
            return Ok(None);
        }

        let comp_threshold = self.config.server.compression_threshold;
        if comp_threshold >= 0 {
            let set_comp = CSetCompression::new(VarInt(comp_threshold));
            let comp_bytes = set_comp
                .serialize_packet(&client_version)
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;
            encoder
                .queue(&comp_bytes)
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;
            encoder
                .flush()
                .await
                .map_err(|e| ClientError::EncodeError(e.to_string()))?;

            let comp_level = self.config.server.compression_level.clamp(0, 9) as u32;
            decoder.set_compression(comp_threshold as usize);
            encoder.set_compression(comp_threshold as usize, comp_level);
        }

        let (server_name, backend_cfg) = match self.router.resolve_server(&virtual_host) {
            Some(res) => res,
            None => {
                warn!(
                    "[{}] No backend server found for host '{}'",
                    self.peer_addr, virtual_host
                );
                Self::kick(
                    encoder,
                    client_version,
                    "No default or matching backend Minecraft server is configured on the proxy.",
                )
                .await?;
                return Ok(None);
            }
        };

        let fallback_server = if self.config.routing.try_fallback_on_connect_failure {
            self.config
                .routing
                .fallback_server
                .as_ref()
                .and_then(|fb_name| {
                    self.config
                        .servers
                        .get(fb_name)
                        .map(|cfg| (fb_name.clone(), cfg.clone()))
                })
        } else {
            None
        };

        let bridge = BackendBridge::new(
            server_name,
            backend_cfg,
            fallback_server,
            client_ip,
            client_version,
            virtual_host,
            authenticated_player,
            self.config.security.max_packets_per_sec,
            self.online_players.clone(),
            Arc::new(self.config.network.clone()),
            self.config.server.compression_level,
            self.session_manager.clone(),
            self.command_dispatcher.clone(),
            self.config.clone(),
            self.plugin_manager.clone(),
        );

        Ok(Some(bridge))
    }

    /// Helper to send formatted CLoginDisconnect packet to client
    async fn kick(
        encoder: &mut PacketWriter<ClientWriter>,
        version: JavaMinecraftVersion,
        reason: &str,
    ) -> Result<(), ClientError> {
        let json_reason = format!(
            r#"{{"text":"[Vine Proxy] {}","color":"red"}}"#,
            reason.replace('"', "\\\"")
        );
        let disconnect = CLoginDisconnect::new(json_reason);
        let bytes = disconnect
            .serialize_packet(&version)
            .map_err(|e| ClientError::EncodeError(e.to_string()))?;
        let _ = encoder.queue(&bytes);
        let _ = encoder.flush().await;
        Ok(())
    }
}
