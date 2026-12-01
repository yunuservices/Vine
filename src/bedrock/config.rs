use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

pub const CURRENT_BEDROCK_MC_VERSION: &str = "1.26.63";
pub const CURRENT_BEDROCK_MC_PROTOCOL: u32 = 2225;
pub const NETHERNET_DISCOVERY_PORT: u16 = 7551;

/// Configuration options for Bedrock Edition `NetherNet` support.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BedrockConfig {
    /// Whether the Bedrock `NetherNet` signaling, ICE and discovery listeners are enabled
    pub enabled: bool,
    /// Shared TCP (HTTP signaling and status) and UDP (ICE and direct discovery) address
    pub bind_address: String,
    /// Whether encrypted `NetherNet` LAN discovery on UDP port 7551 is enabled
    pub lan_discovery: bool,
    /// Whether Xbox Live authentication is required (self-signed identities are accepted when false)
    pub online_mode: bool,
    /// Whether hardcore mode is advertised in discovery responses
    pub hardcore: bool,
    /// Server list description; use \n for a second line
    pub motd: String,
    /// Level / world name advertised in status and discovery responses
    pub level_name: String,
    /// Protocol version advertised (2225 corresponds to Bedrock 1.26.63)
    pub protocol_version: u32,
    /// Bedrock version string advertised (e.g. "1.26.63")
    pub version_name: String,
    /// Game mode ID (0 = Survival, 1 = Creative, 2 = Adventure, 3 = Spectator)
    #[serde(alias = "game_type")]
    pub game_mode_id: u8,
    /// Maximum Bedrock players advertised (0 to inherit global server max_players)
    pub max_players: u32,
    /// 64-bit `NetherNet` network ID (0 generates a random ID on startup)
    #[serde(alias = "server_guid")]
    pub network_id: u64,
    /// Public IP advertised in rewritten WebRTC host candidates when behind NAT
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ip: Option<IpAddr>,
    /// Bedrock `NetherNet` backend address (e.g. "127.0.0.1:19133") that signaling and ICE traffic is relayed to
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend_address: Option<String>,
}

impl Default for BedrockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_address: "0.0.0.0:19132".to_string(),
            lan_discovery: false,
            online_mode: true,
            hardcore: false,
            motd: "A Vine Server".to_string(),
            level_name: "Vine Proxy".to_string(),
            protocol_version: CURRENT_BEDROCK_MC_PROTOCOL,
            version_name: CURRENT_BEDROCK_MC_VERSION.to_string(),
            game_mode_id: 0,
            max_players: 100,
            network_id: 0,
            external_ip: None,
            backend_address: None,
        }
    }
}

impl BedrockConfig {
    pub(crate) fn validate(&self, errors: &mut Vec<String>) {
        if !self.enabled {
            return;
        }
        if self.bind_address.parse::<SocketAddr>().is_err() {
            errors.push(format!(
                "bedrock.bind_address '{}' is not an IP address with a port",
                self.bind_address
            ));
        }
        if let Some(backend) = &self.backend_address
            && crate::command::send::parse_address(backend).is_none()
        {
            errors.push(format!(
                "bedrock.backend_address '{backend}' is not a host with a port"
            ));
        }
    }
}
