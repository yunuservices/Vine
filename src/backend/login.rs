use std::time::Duration;

use crate::protocol::packets::handshake::{Handshake, HandshakeIntent};
use crate::protocol::{PacketReader, PacketWriter, ProtocolVersion, encode_packet};
use pumpkin_protocol::ClientPacket;
use pumpkin_protocol::codec::var_int::VarInt;
use pumpkin_protocol::java::client::login::{
    CLoginDisconnect, CLoginPluginRequest, CLoginSuccess, CSetCompression,
};
use pumpkin_protocol::java::server::login::{SLoginPluginResponse, SLoginStart};
use pumpkin_protocol::packet::MultiVersionJavaPacket;
use pumpkin_protocol::ser::NetworkReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::backend::bridge::{BackendBridge, BridgeError};
use crate::backend::forwarding::{
    ForwardingHelper, VELOCITY_PLAYER_INFO_CHANNEL, VINE_PLAYER_INFO_CHANNEL,
};
use crate::config::{BackendConfig, ForwardingMode};
use crate::network;

impl BackendBridge {
    /// Establishes connection to backend with retry attempts and timeout
    async fn connect_to_backend(
        server_name: &str,
        address: &str,
        timeout_secs: u64,
        retries: u32,
    ) -> Result<TcpStream, BridgeError> {
        let connect_timeout = Duration::from_secs(timeout_secs);
        let mut last_err = None;

        for attempt in 1..=retries.max(1) {
            match timeout(connect_timeout, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => {
                    debug!(
                        "Connection attempt {}/{} to '{}' ({}) failed: {}",
                        attempt, retries, server_name, address, e
                    );
                    last_err = Some(e);
                }
                Err(_) => {
                    debug!(
                        "Connection attempt {}/{} to '{}' ({}) timed out after {}s",
                        attempt, retries, server_name, address, timeout_secs
                    );
                    last_err = Some(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("Connection timed out after {}s", timeout_secs),
                    ));
                }
            }

            if attempt < retries {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }

        Err(BridgeError::ConnectFailed(
            server_name.to_string(),
            last_err.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "Failed to connect")
            }),
        ))
    }

    /// Connects to a backend server, configures the socket, and executes the login sequence
    pub(super) async fn login_backend(
        &self,
        server_name: &str,
        active_config: &BackendConfig,
    ) -> Result<
        (
            PacketReader<crate::network::BackendReader>,
            PacketWriter<crate::network::BackendWriter>,
            Vec<u8>,
        ),
        BridgeError,
    > {
        let backend_stream = Self::connect_to_backend(
            server_name,
            &active_config.address,
            self.network_config.backend_connect_timeout_secs,
            self.network_config.backend_connect_retry_attempts,
        )
        .await?;

        if let Err(e) = network::configure_backend_socket(&backend_stream, &self.network_config) {
            debug!("Failed to configure backend socket: {}", e);
        }

        let (backend_read, backend_write) = backend_stream.into_split();
        let mut backend_decoder = PacketReader::new(tokio::io::BufReader::with_capacity(
            crate::network::IO_BUFFER_SIZE,
            backend_read,
        ));
        let mut backend_encoder = PacketWriter::new(tokio::io::BufWriter::with_capacity(
            crate::network::IO_BUFFER_SIZE,
            backend_write,
        ));

        let backend_host = match active_config.forwarding {
            ForwardingMode::BungeeCord => ForwardingHelper::build_bungeecord_host(
                &self.virtual_host,
                &self.client_ip,
                &self.player,
            ),
            ForwardingMode::Velocity | ForwardingMode::Vine | ForwardingMode::None => {
                self.virtual_host.clone()
            }
        };

        let client_protocol = self.client_version.protocol_version();
        let handshake_packet = Handshake {
            protocol_version: client_protocol,
            server_address: backend_host,
            server_port: 25565,
            intent: HandshakeIntent::Login,
        };

        let handshake_bytes =
            encode_packet(&handshake_packet, ProtocolVersion(client_protocol as u32))
                .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
        backend_encoder
            .queue(&handshake_bytes)
            .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
        backend_encoder
            .flush()
            .await
            .map_err(|e| BridgeError::EncodeError(e.to_string()))?;

        let login_start_packet = SLoginStart {
            name: self.player.username.clone().into_boxed_str(),
            uuid: self.player.id,
        };
        let login_start_bytes = login_start_packet
            .serialize_packet(&self.client_version)
            .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
        backend_encoder
            .queue(&login_start_bytes)
            .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
        backend_encoder
            .flush()
            .await
            .map_err(|e| BridgeError::EncodeError(e.to_string()))?;

        let login_timeout_dur = Duration::from_secs(self.network_config.backend_login_timeout_secs);
        let login_disconnect_id = CLoginDisconnect::to_id(self.client_version);
        let login_plugin_request_id = CLoginPluginRequest::to_id(self.client_version);
        let login_compression_id = CSetCompression::to_id(self.client_version);
        let login_success_id = CLoginSuccess::to_id(self.client_version);

        loop {
            let raw_packet = timeout(login_timeout_dur, backend_decoder.read_packet())
                .await
                .map_err(|_| BridgeError::LoginTimeout(server_name.to_string()))?
                .map_err(|e| BridgeError::DecodeError(e.to_string()))?;

            if raw_packet.id == login_disconnect_id {
                let mut cur = &raw_packet.payload[..];
                let reason = cur
                    .get_str()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|_| "Disconnected by backend during login".to_string());
                warn!(
                    "Backend '{}' disconnected '{}' during login: {}",
                    server_name, self.player.username, reason
                );
                return Err(BridgeError::LoginDisconnected(reason));
            } else if raw_packet.id == login_plugin_request_id {
                let mut cur = &raw_packet.payload[..];
                let message_id = cur
                    .get_var_int()
                    .map_err(|e| BridgeError::DecodeError(e.to_string()))?;
                let channel = cur
                    .get_str()
                    .map_err(|e| BridgeError::DecodeError(e.to_string()))?;

                debug!(
                    "Backend requested login plugin message on channel '{}'",
                    channel
                );

                if channel.as_ref() == VINE_PLAYER_INFO_CHANNEL {
                    let secret = active_config
                        .secret
                        .as_deref()
                        .ok_or_else(|| BridgeError::VineError("Secret missing".to_string()))?;

                    let mut challenge = [0u8; 16];
                    if cur.len() >= 17 {
                        challenge.copy_from_slice(&cur[1..17]);
                    } else if cur.len() >= 16 {
                        challenge.copy_from_slice(&cur[0..16]);
                    }

                    let vine_data = ForwardingHelper::build_vine_payload(
                        secret,
                        &self.client_ip,
                        &self.player,
                        &challenge,
                    )
                    .map_err(|e| BridgeError::VineError(e.to_string()))?;

                    let plugin_response = SLoginPluginResponse {
                        message_id,
                        data: Some(vine_data.into_boxed_slice()),
                    };

                    let resp_bytes = plugin_response
                        .serialize_packet(&self.client_version)
                        .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
                    backend_encoder
                        .queue(&resp_bytes)
                        .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
                    backend_encoder
                        .flush()
                        .await
                        .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
                } else if channel.as_ref() == VELOCITY_PLAYER_INFO_CHANNEL {
                    let secret = active_config
                        .secret
                        .as_deref()
                        .ok_or_else(|| BridgeError::VelocityError("Secret missing".to_string()))?;

                    let velocity_data = ForwardingHelper::build_velocity_payload(
                        secret,
                        &self.client_ip,
                        &self.player,
                    )
                    .map_err(|e| BridgeError::VelocityError(e.to_string()))?;

                    let plugin_response = SLoginPluginResponse {
                        message_id,
                        data: Some(velocity_data.into_boxed_slice()),
                    };

                    let resp_bytes = plugin_response
                        .serialize_packet(&self.client_version)
                        .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
                    backend_encoder
                        .queue(&resp_bytes)
                        .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
                    backend_encoder
                        .flush()
                        .await
                        .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
                } else {
                    let plugin_response = SLoginPluginResponse {
                        message_id,
                        data: None,
                    };
                    let resp_bytes = plugin_response
                        .serialize_packet(&self.client_version)
                        .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
                    backend_encoder
                        .queue(&resp_bytes)
                        .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
                    backend_encoder
                        .flush()
                        .await
                        .map_err(|e| BridgeError::EncodeError(e.to_string()))?;
                }
            } else if raw_packet.id == login_compression_id {
                let mut cur = &raw_packet.payload[..];
                let threshold = cur
                    .get_var_int()
                    .map_err(|e| BridgeError::DecodeError(e.to_string()))?
                    .0;
                debug!("Backend enabled compression threshold: {} bytes", threshold);
                if threshold >= 0 {
                    let comp_level = self.compression_level.clamp(0, 9) as u32;
                    backend_decoder.set_compression(threshold as usize);
                    backend_encoder.set_compression(threshold as usize, comp_level);
                }
            } else if raw_packet.id == login_success_id {
                debug!(
                    "Login successful on backend for '{}'!",
                    self.player.username
                );

                let mut full_packet = Vec::with_capacity(5 + raw_packet.payload.len());
                let _ = VarInt(raw_packet.id).encode(&mut full_packet);
                full_packet.extend_from_slice(&raw_packet.payload);
                return Ok((backend_decoder, backend_encoder, full_packet));
            } else {
                debug!(
                    "Unhandled packet during login (ID: {}), skipping",
                    raw_packet.id
                );
            }
        }
    }
}
