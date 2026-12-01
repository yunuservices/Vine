use serde::{Deserialize, Serialize};
use std::{collections::HashMap, io::Write, path::Path};

use crate::protocol::ProtocolVersion;
use crate::protocol::version::VersionRange;

fn default_true() -> bool {
    true
}

fn default_compression_level() -> i32 {
    6
}

fn default_shutdown_timeout() -> u64 {
    10
}

fn default_tcp_keepalive() -> u64 {
    60
}

fn default_handshake_timeout() -> u64 {
    10
}

fn default_status_timeout() -> u64 {
    5
}

fn default_login_timeout() -> u64 {
    15
}

fn default_backend_connect_timeout() -> u64 {
    5
}

fn default_backend_login_timeout() -> u64 {
    15
}

fn default_backend_retries() -> u32 {
    2
}

fn default_listen_backlog() -> u32 {
    1024
}

fn default_read_timeout() -> u64 {
    30
}

fn default_max_bytes_per_sec() -> usize {
    4 * 1024 * 1024
}

fn default_command_interval_ms() -> u64 {
    50
}

fn default_tab_complete_interval_ms() -> u64 {
    10
}

const LEGACY_PLACEHOLDER_SECRET: &str = "vine-velocity-secret-change-me";
const FORWARDING_SECRET_ENV: &str = "VINE_FORWARDING_SECRET";
const BIND_ADDRESS_ENV: &str = "VINE_BIND_ADDRESS";

fn default_forwarding_secret_file() -> String {
    "forwarding.secret".to_string()
}

fn default_vine_key_file() -> String {
    "vine-forwarding.key".to_string()
}

fn default_locale() -> String {
    "en_us".to_string()
}

fn generate_forwarding_secret() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub motd: MotdConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default = "default_servers")]
    pub servers: HashMap<String, BackendConfig>,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub bedrock: crate::bedrock::BedrockConfig,
    #[serde(default)]
    pub permissions: PermissionsConfig,
    #[serde(default)]
    pub plugins: PluginConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_plugins_dir")]
    pub plugin_dir: String,
    /// Linear memory a single plugin may allocate, in MB; unlimited when not set
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mb: Option<u64>,
    /// A plugin call running longer than this disables the plugin
    #[serde(default = "default_plugin_call_timeout_ms")]
    pub call_timeout_ms: u64,
    /// Permissions no plugin gets, even when it asks for them
    #[serde(default)]
    pub blocked_permissions: Vec<String>,
    /// Hand plugins every environment variable of the proxy
    #[serde(default)]
    pub inherit_env: bool,
    /// Let plugin sockets reach only loopback addresses
    #[serde(default)]
    pub loopback_only: bool,
    /// Refuse plugins with an invalid Ed25519 signature
    #[serde(default)]
    pub verify_signatures: bool,
    /// With verify_signatures on, still load plugins without a signature
    #[serde(default = "default_true")]
    pub allow_unsigned: bool,
    /// Hex Ed25519 public keys plugins must be signed with; any key when empty
    #[serde(default)]
    pub trusted_public_keys: Vec<String>,
    /// Settings for single plugins, by the name they report
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub overrides: HashMap<String, PluginOverride>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginOverride {
    pub enabled: bool,
    pub allow_unsigned: Option<bool>,
    pub max_memory_mb: Option<u64>,
    /// Blocked for this plugin on top of plugins.blocked_permissions
    pub blocked_permissions: Vec<String>,
    pub loopback_only: Option<bool>,
    /// Environment variables this plugin sees
    pub environment: HashMap<String, String>,
}

impl Default for PluginOverride {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_unsigned: None,
            max_memory_mb: None,
            blocked_permissions: Vec::new(),
            loopback_only: None,
            environment: HashMap::new(),
        }
    }
}

impl PluginConfig {
    /// Memory limit in bytes for the named plugin, or the most any plugin gets without a name;
    /// None is unlimited
    pub fn memory_limit(&self, name: Option<&str>) -> Option<usize> {
        let mb = match name {
            Some(name) => self
                .overrides
                .get(name)
                .and_then(|o| o.max_memory_mb)
                .or(self.max_memory_mb),
            None => self.max_memory_mb.map(|global| {
                self.overrides
                    .values()
                    .filter_map(|o| o.max_memory_mb)
                    .fold(global, u64::max)
            }),
        }?;
        Some(usize::try_from(mb.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX))
    }

    fn validate(&self, errors: &mut Vec<String>) {
        for key in &self.trusted_public_keys {
            let key = key.trim();
            if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                errors.push(format!(
                    "plugins.trusted_public_keys entry '{key}' is not a 64-character hex Ed25519 key"
                ));
            }
        }
    }

    fn warnings(&self, warnings: &mut Vec<String>) {
        let lists = std::iter::once((
            "plugins.blocked_permissions".to_string(),
            &self.blocked_permissions,
        ))
        .chain(self.overrides.iter().map(|(name, o)| {
            (
                format!("plugins.overrides.{name}.blocked_permissions"),
                &o.blocked_permissions,
            )
        }));
        for (field, list) in lists {
            for permission in list {
                if !crate::plugin::permissions::is_known(permission) {
                    warnings.push(format!("{field} lists unknown permission '{permission}'"));
                }
            }
        }
    }
}

fn default_plugin_call_timeout_ms() -> u64 {
    5000
}

fn default_plugins_dir() -> String {
    "./plugins".to_string()
}

impl Default for PluginConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            plugin_dir: default_plugins_dir(),
            max_memory_mb: None,
            call_timeout_ms: default_plugin_call_timeout_ms(),
            blocked_permissions: Vec::new(),
            inherit_env: false,
            loopback_only: false,
            verify_signatures: false,
            allow_unsigned: true,
            trusted_public_keys: Vec::new(),
            overrides: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Address and port for the proxy to listen on
    pub bind_address: String,
    /// Whether to verify player accounts with Mojang session servers
    pub online_mode: bool,
    /// Send player IP to Mojang during session authentication to prevent proxy hijacking
    pub prevent_proxy_connections: bool,
    /// Packets of at least this many bytes are compressed (-1 = off, 0 = every packet, e.g. 256)
    pub compression_threshold: i32,
    /// zlib compression level (-1 = zlib's default, 0 = none, 1 = fastest, 9 = smallest)
    #[serde(default = "default_compression_level")]
    pub compression_level: i32,
    /// Graceful shutdown timeout in seconds to wait for active connections to close
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout_secs: u64,
    /// Shared secret for velocity backends without their own `secret`
    #[serde(default = "default_forwarding_secret_file")]
    pub forwarding_secret_file: String,
    /// Signing key for vine backends without their own `secret`, kept apart from the velocity
    /// secret so velocity backends cannot sign for vine ones
    #[serde(default = "default_vine_key_file")]
    pub vine_key_file: String,
    /// Require 1.19-1.19.2 clients to present a Mojang-signed chat key in online mode
    #[serde(default = "default_true")]
    pub force_key_authentication: bool,
    /// Language used when a player's own language has no translation, e.g. `en_us`
    #[serde(default = "default_locale")]
    pub default_locale: String,
    /// Let in 1.20.5+ players another server sent here with a transfer
    #[serde(default)]
    pub accept_transfers: bool,
    /// A second login of an online account disconnects the first one instead of being refused
    #[serde(default)]
    pub kick_existing_players: bool,
    /// Answer backend plugins asking the proxy things on the BungeeCord channel
    #[serde(default = "default_true")]
    pub bungee_plugin_message_channel: bool,
    /// Server brand on the client's debug screen: `{backend}` is the backend's own brand,
    /// `{server}` its name here, `{version}` Vine's version; empty leaves the backend's brand
    #[serde(default = "default_brand")]
    pub brand: String,
    /// Oldest Minecraft version players may join with, e.g. "1.8" (empty = no limit)
    #[serde(default)]
    pub min_version: String,
    /// Newest Minecraft version players may join with, e.g. "1.20.4" (empty = no limit)
    #[serde(default)]
    pub max_version: String,
    /// `min_version` and `max_version` as protocols
    #[serde(skip)]
    pub versions: VersionRange,
}

fn default_brand() -> String {
    "{backend} (Vine)".to_string()
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: "0.0.0.0:25565".to_string(),
            online_mode: true,
            prevent_proxy_connections: false,
            compression_threshold: 256,
            compression_level: default_compression_level(),
            shutdown_timeout_secs: default_shutdown_timeout(),
            forwarding_secret_file: default_forwarding_secret_file(),
            vine_key_file: default_vine_key_file(),
            force_key_authentication: true,
            default_locale: default_locale(),
            accept_transfers: false,
            kick_existing_players: false,
            bungee_plugin_message_channel: true,
            brand: default_brand(),
            min_version: String::new(),
            max_version: String::new(),
            versions: VersionRange::default(),
        }
    }
}

impl ServerConfig {
    fn resolve_versions(&mut self) {
        self.versions = VersionRange {
            min: ProtocolVersion::from_name(&self.min_version),
            max: ProtocolVersion::from_name(&self.max_version),
        };
    }

    /// The versions players may join with, as they are told it
    pub fn allowed_versions(&self) -> String {
        let supported = ProtocolVersion::supported_range();
        let (first, last) = supported.split_once('-').unwrap_or_default();
        let name = |name: &str, open: &str| match name.trim() {
            "" => open.to_string(),
            name => name.to_string(),
        };
        format!(
            "{} \u{2013} {}",
            name(&self.min_version, first),
            name(&self.max_version, last)
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Enable TCP_NODELAY (disable Nagle's algorithm) on client and backend sockets.
    /// Crucial for eliminating latency spikes in Minecraft packet transmission.
    #[serde(default = "default_true")]
    pub tcp_nodelay: bool,

    /// TCP keepalive interval in seconds on client and backend sockets (0 to disable).
    #[serde(default = "default_tcp_keepalive")]
    pub tcp_keepalive_secs: u64,

    /// Timeout in seconds to wait for initial client Handshake packet
    #[serde(default = "default_handshake_timeout")]
    pub client_handshake_timeout_secs: u64,

    /// Timeout in seconds to wait for client Status/Ping packets
    #[serde(default = "default_status_timeout")]
    pub client_status_timeout_secs: u64,

    /// Timeout in seconds to wait for client LoginStart and Encryption packets
    #[serde(default = "default_login_timeout")]
    pub client_login_timeout_secs: u64,

    /// Timeout in seconds when connecting to a backend server
    #[serde(default = "default_backend_connect_timeout")]
    pub backend_connect_timeout_secs: u64,

    /// Timeout in seconds for backend socket reads during the login handshake phase
    #[serde(default = "default_backend_login_timeout")]
    pub backend_login_timeout_secs: u64,

    /// Number of connection retry attempts when connecting to a backend server before failing
    #[serde(default = "default_backend_retries")]
    pub backend_connect_retry_attempts: u32,

    /// Seconds a playing client, or its backend, may send nothing before it is dropped (0 = off)
    #[serde(default = "default_read_timeout")]
    pub read_timeout_secs: u64,

    /// Optional TCP receive buffer size (SO_RCVBUF) in bytes
    #[serde(default)]
    pub recv_buffer_size: Option<usize>,

    /// Optional TCP send buffer size (SO_SNDBUF) in bytes
    #[serde(default)]
    pub send_buffer_size: Option<usize>,

    /// TCP listen backlog queue size
    #[serde(default = "default_listen_backlog")]
    pub listen_backlog: u32,

    /// Support HAProxy PROXY Protocol (v1 and v2) from upstream reverse proxies (e.g. Cloudflare Spectrum, HAProxy)
    #[serde(default)]
    pub proxy_protocol: bool,

    /// IPs or CIDR ranges allowed to send PROXY headers; required when proxy_protocol is on
    #[serde(default)]
    pub proxy_protocol_trusted_proxies: Vec<String>,

    /// Log incoming server list status pings in the console
    #[serde(default)]
    pub log_pings: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            tcp_nodelay: default_true(),
            tcp_keepalive_secs: default_tcp_keepalive(),
            client_handshake_timeout_secs: default_handshake_timeout(),
            client_status_timeout_secs: default_status_timeout(),
            client_login_timeout_secs: default_login_timeout(),
            backend_connect_timeout_secs: default_backend_connect_timeout(),
            backend_login_timeout_secs: default_backend_login_timeout(),
            backend_connect_retry_attempts: default_backend_retries(),
            read_timeout_secs: default_read_timeout(),
            recv_buffer_size: None,
            send_buffer_size: None,
            listen_backlog: default_listen_backlog(),
            proxy_protocol: false,
            proxy_protocol_trusted_proxies: Vec::new(),
            log_pings: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct MotdConfig {
    /// Server list description; use \n for a second line
    pub text: String,
    /// Maximum players shown in the server list ping
    pub max_players: u32,
    /// Version text clients Vine does not support see in the server list; empty for
    /// "Vine <supported versions>"
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version_name: String,
    /// Protocol reported to clients Vine does not support; 0 for the newest one Vine supports
    #[serde(skip_serializing_if = "is_zero")]
    pub protocol_version: i32,
    /// Optional sample player list shown on hover in server list
    pub sample_players: Vec<String>,
    /// Optional path to a 64x64 PNG file for the server list icon (favicons)
    #[serde(default)]
    pub icon_path: Option<String>,
    /// Whether to show the player sample list on hover in the multiplayer menu
    #[serde(default = "default_true")]
    pub show_sample_players: bool,
}

fn is_zero(value: &i32) -> bool {
    *value == 0
}

impl Default for MotdConfig {
    fn default() -> Self {
        Self {
            text: "A Vine Server".to_string(),
            max_players: 100,
            version_name: String::new(),
            protocol_version: 0,
            sample_players: Vec::new(),
            icon_path: None,
            show_sample_players: true,
        }
    }
}

impl MotdConfig {
    /// Fills in the version text and protocol left to Vine, so they follow the versions players
    /// may join with
    fn normalize(&mut self, server: &ServerConfig) {
        if self.version_name.is_empty() {
            self.version_name = format!("Vine {}", server.allowed_versions());
        }
        if self.protocol_version == 0 {
            self.protocol_version = crate::protocol::ProtocolVersion::latest().0 as i32;
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Enable connection rate limiting per IP
    pub rate_limit_enabled: bool,
    /// Maximum new TCP connections per second per IP
    pub max_connections_per_sec: u32,
    /// Burst allowance for new connections
    pub connection_burst: u32,
    /// Maximum packets per second from a single client before being kicked for flooding (0 = off)
    pub max_packets_per_sec: u32,
    /// Maximum bytes per second a single client may send, counted once decompressed (0 = off)
    #[serde(default = "default_max_bytes_per_sec")]
    pub max_bytes_per_sec: usize,
    /// Least milliseconds between two proxy commands from one player; sooner ones wait (0 = off)
    #[serde(default = "default_command_interval_ms")]
    pub command_interval_ms: u64,
    /// Least milliseconds between two suggestion requests the proxy answers for one player;
    /// sooner ones are dropped (0 = off)
    #[serde(default = "default_tab_complete_interval_ms")]
    pub tab_complete_interval_ms: u64,
    /// Maximum packet size a logged-in client may send, in bytes, both on the wire and once
    /// inflated (default 2MB; the wire size is capped at the protocol maximum of 2097151;
    /// 0 = the protocol maximum)
    pub max_packet_size: usize,
    /// Enforce strict Minecraft username validation (^[a-zA-Z0-9_]{2,16}$)
    pub validate_usernames: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            rate_limit_enabled: true,
            max_connections_per_sec: 5,
            connection_burst: 10,
            max_packets_per_sec: 500,
            max_bytes_per_sec: default_max_bytes_per_sec(),
            command_interval_ms: default_command_interval_ms(),
            tab_complete_interval_ms: default_tab_complete_interval_ms(),
            max_packet_size: 2 * 1024 * 1024,
            validate_usernames: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoutingConfig {
    /// Servers tried in order when a player joins, and when their server goes down or kicks them
    #[serde(default, rename = "try")]
    pub try_servers: Vec<String>,
    /// Older form of `try`: the first server
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_server: String,
    /// Older form of `try`: the server after `default_server`
    #[serde(default)]
    pub fallback_server: Option<String>,
    /// Hostname players connect with, to the server or servers to try for them instead of `try`
    #[serde(default)]
    pub forced_hosts: HashMap<String, ServerList>,
    /// Move players on to the next server when one cannot be reached or drops them
    #[serde(default = "default_true")]
    pub try_fallback_on_connect_failure: bool,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            try_servers: vec!["lobby".to_string(), "survival".to_string()],
            default_server: String::new(),
            fallback_server: None,
            forced_hosts: HashMap::from([
                (
                    "survival.example.com".to_string(),
                    ServerList::One("survival".to_string()),
                ),
                (
                    "vanilla.example.com".to_string(),
                    ServerList::Many(vec!["vanilla".to_string(), "lobby".to_string()]),
                ),
            ]),
            try_fallback_on_connect_failure: true,
        }
    }
}

impl RoutingConfig {
    /// Folds `default_server` and `fallback_server` into `try` and normalizes the hostnames
    fn normalize(&mut self) {
        if self.try_servers.is_empty() {
            if !self.default_server.is_empty() {
                self.try_servers.push(self.default_server.clone());
            }
            self.try_servers.extend(self.fallback_server.clone());
        } else if !self.default_server.is_empty() || self.fallback_server.is_some() {
            tracing::warn!(
                "routing.default_server and routing.fallback_server are ignored because routing.try is set"
            );
        }
        self.forced_hosts = std::mem::take(&mut self.forced_hosts)
            .into_iter()
            .map(|(host, servers)| (normalize_host(&host), servers))
            .collect();
    }

    /// Server players join when nothing else picks one
    pub fn first_server(&self) -> &str {
        self.try_servers.first().map_or("", String::as_str)
    }

    /// Servers to try, in order, for a player who connected with this hostname
    pub fn servers_for(&self, host: &str) -> &[String] {
        self.forced_hosts
            .get(&normalize_host(host))
            .map_or(&self.try_servers, ServerList::names)
    }

    /// Each forced host with the first server it sends players to
    pub fn forced_host_firsts(&self) -> HashMap<String, String> {
        self.forced_hosts
            .iter()
            .filter_map(|(host, servers)| Some((host.clone(), servers.names().first()?.clone())))
            .collect()
    }
}

/// One server name, or several to try in order
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ServerList {
    One(String),
    Many(Vec<String>),
}

impl ServerList {
    pub fn names(&self) -> &[String] {
        match self {
            Self::One(name) => std::slice::from_ref(name),
            Self::Many(names) => names,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ForwardingMode {
    /// Plain connection without forwarding info (for Vanilla servers in offline-mode)
    #[default]
    None,
    /// BungeeCord IP forwarding (for Bukkit, Spigot, PaperMC with bungeecord: true)
    BungeeCord,
    /// Velocity modern forwarding with HMAC-SHA256 secret (for PaperMC, Purpur, Pumpkin)
    Velocity,
    /// Vine modern forwarding with Ed25519 asymmetric signatures, timestamp, and challenge nonce (for Pumpkin)
    Vine,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackendConfig {
    /// Address of backend server (e.g. "127.0.0.1:25566")
    pub address: String,
    /// Forwarding mode to use when connecting to this backend
    #[serde(default)]
    pub forwarding: ForwardingMode,
    /// Secret key required if forwarding mode is Velocity
    #[serde(default)]
    pub secret: Option<String>,
    /// Hex Ed25519 telemetry public key of this backend, so the telemetry service can verify
    /// that it sits behind this proxy
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Optional custom 64x64 PNG status icon path for this backend / virtual host
    #[serde(default)]
    pub icon_path: Option<String>,
    /// Optional server list description for this backend / virtual host
    #[serde(default)]
    pub motd: Option<String>,
}

fn default_telemetry_interval() -> u64 {
    300
}

fn default_telemetry_endpoint() -> String {
    "https://telemetry.pumpkinmc.org/v1/heartbeat".to_string()
}

/// Telemetry configuration options.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelemetryConfig {
    /// Whether anonymous telemetry is enabled (default: true)
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Custom telemetry backend ingestion endpoint
    #[serde(default = "default_telemetry_endpoint")]
    pub endpoint: String,
    /// Heartbeat interval in seconds (default: 300 seconds / 5 minutes). Minimum 60s.
    #[serde(default = "default_telemetry_interval")]
    pub interval_secs: u64,
    /// Whether to opt-in to displaying this proxy in the public community directory.
    #[serde(default)]
    pub public: bool,
    /// Public server/proxy name displayed on the analytics dashboard if public is true.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Hex Ed25519 telemetry public key of the Vine proxy in front of this one, if any
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_public_key: Option<String>,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            endpoint: default_telemetry_endpoint(),
            interval_secs: 300,
            public: false,
            server_name: None,
            upstream_public_key: None,
        }
    }
}

/// The file written on first start; it is also what `Config::default()` returns
const DEFAULT_CONFIG: &str = include_str!("default-vine.toml");

fn default_servers() -> HashMap<String, BackendConfig> {
    Config::default().servers
}

impl Default for Config {
    fn default() -> Self {
        let mut config: Config =
            toml::from_str(DEFAULT_CONFIG).expect("the default configuration parses");
        config.routing.normalize();
        config.motd.normalize(&config.server);
        config.server.resolve_versions();
        config
    }
}

pub use crate::permissions::PermissionsConfig;

pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn needs_secret(server: &BackendConfig, mode: ForwardingMode) -> bool {
    server.forwarding == mode && server.secret.as_deref().is_none_or(|s| s.trim().is_empty())
}

fn load_or_create_secret_file(
    path: &Path,
    usage: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match std::fs::read_to_string(path) {
        Ok(content) if content.trim().is_empty() => {
            Err(format!("forwarding secret file '{}' is empty", path.display()).into())
        }
        Ok(content) => Ok(content.trim().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let secret = generate_forwarding_secret();
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(path)?.write_all(secret.as_bytes())?;
            tracing::info!("Generated '{}'; {usage}", path.display());
            Ok(secret)
        }
        Err(e) => Err(format!(
            "failed to read forwarding secret file '{}': {e}",
            path.display()
        )
        .into()),
    }
}

impl Config {
    pub fn load_or_create<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let path = path.as_ref();
        let mut config = if path.exists() {
            let text = std::fs::read_to_string(path)?;
            let mut unknown = Vec::new();
            let mut config: Config =
                serde_ignored::deserialize(toml::Deserializer::parse(&text)?, |key| {
                    unknown.push(key.to_string())
                })?;
            for key in unknown {
                tracing::warn!("Unknown setting '{key}' in '{}' is ignored", path.display());
            }
            config.routing.normalize();
            config.motd.normalize(&config.server);
            config
        } else {
            std::fs::write(path, DEFAULT_CONFIG)?;
            Config::default()
        };
        config.server.resolve_versions();
        // Hosting panels assign the port at start, so it wins over the file
        if let Ok(bind) = std::env::var(BIND_ADDRESS_ENV)
            && !bind.trim().is_empty()
        {
            config.server.bind_address = bind.trim().to_string();
        }
        let env_secret = std::env::var(FORWARDING_SECRET_ENV).ok();
        config.resolve_forwarding_secret(path.parent().unwrap_or(Path::new("")), env_secret)?;
        config.validate()?;
        for warning in config.warnings() {
            tracing::warn!("{warning}");
        }
        Ok(config)
    }

    fn resolve_forwarding_secret(
        &mut self,
        config_dir: &Path,
        env_secret: Option<String>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let had_velocity_secret = config_dir
            .join(&self.server.forwarding_secret_file)
            .exists();
        let uses_velocity = self
            .servers
            .values()
            .any(|s| needs_secret(s, ForwardingMode::Velocity));
        if uses_velocity {
            let secret = match env_secret.as_deref().map(str::trim) {
                Some(secret) if !secret.is_empty() => secret.to_string(),
                _ => load_or_create_secret_file(
                    &config_dir.join(&self.server.forwarding_secret_file),
                    "use it as proxies.velocity.secret in each Paper backend",
                )?,
            };
            for server in self
                .servers
                .values_mut()
                .filter(|s| needs_secret(s, ForwardingMode::Velocity))
            {
                server.secret = Some(secret.clone());
            }
        }
        if self
            .servers
            .values()
            .any(|s| needs_secret(s, ForwardingMode::Vine))
        {
            let key_path = config_dir.join(&self.server.vine_key_file);
            // Installs from before the key existed signed with the velocity secret, so their
            // Pumpkin backends stop accepting players until they get the new public key. A config
            // cannot tell those apart from a first vine server, so this only says what to check.
            if !key_path.exists() && had_velocity_secret {
                tracing::info!(
                    "Vine forwarding signs with its own key in '{}', not '{}'; a Pumpkin backend \
                     set up with the old one needs the Vine public key logged below",
                    key_path.display(),
                    self.server.forwarding_secret_file
                );
            }
            if !uses_velocity && env_secret.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                tracing::warn!(
                    "{FORWARDING_SECRET_ENV} only applies to velocity servers; vine servers use '{}'",
                    key_path.display()
                );
            }
            let key = load_or_create_secret_file(
                &key_path,
                "give each Pumpkin backend the Vine public key logged below",
            )?;
            for server in self
                .servers
                .values_mut()
                .filter(|s| needs_secret(s, ForwardingMode::Vine))
            {
                server.secret = Some(key.clone());
            }
        }
        Ok(())
    }

    /// Checks every setting and reports all problems at once
    pub fn validate(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        if self.server.compression_threshold < -1 {
            errors.push("server.compression_threshold must be -1 (off) or more".to_string());
        }
        if !(-1..=9).contains(&self.server.compression_level) {
            errors.push("server.compression_level must be between -1 and 9".to_string());
        }
        let server = &self.server;
        let versions = [
            ("server.min_version", &server.min_version),
            ("server.max_version", &server.max_version),
        ];
        for (field, name) in versions {
            if !name.trim().is_empty() && ProtocolVersion::from_name(name).is_none() {
                errors.push(format!(
                    "{field} '{name}' is not a Minecraft version Vine knows"
                ));
            }
        }
        if let (Some(min), Some(max)) = (
            ProtocolVersion::from_name(&server.min_version),
            ProtocolVersion::from_name(&server.max_version),
        ) && min > max
        {
            errors.push("server.min_version is newer than server.max_version".to_string());
        }
        let security = &self.security;
        if security.max_packet_size != 0
            && security.max_packet_size < crate::client::LOGIN_PACKET_LIMIT
        {
            errors.push(format!(
                "security.max_packet_size must be 0 (the protocol maximum) or at least {}",
                crate::client::LOGIN_PACKET_LIMIT
            ));
        }
        if security.rate_limit_enabled
            && (security.max_connections_per_sec == 0 || security.connection_burst == 0)
        {
            errors.push(
                "security.max_connections_per_sec and security.connection_burst must be at least 1 \
                 while rate limiting is on"
                    .to_string(),
            );
        }
        if self.network.proxy_protocol && self.network.proxy_protocol_trusted_proxies.is_empty() {
            errors.push(
                "network.proxy_protocol is on, but network.proxy_protocol_trusted_proxies is empty; \
                 list the proxies allowed to send PROXY headers (\"0.0.0.0/0\" and \"::/0\" trust every address)"
                    .to_string(),
            );
        }
        for entry in &self.network.proxy_protocol_trusted_proxies {
            if crate::network::IpRange::parse(entry).is_none() {
                errors.push(format!(
                    "invalid entry '{entry}' in network.proxy_protocol_trusted_proxies"
                ));
            }
        }
        if self.routing.try_servers.is_empty() {
            errors.push("routing.try is empty; list the servers players join".to_string());
        }
        let routes = self
            .routing
            .try_servers
            .iter()
            .map(|name| ("routing.try", name))
            .chain(
                self.routing
                    .forced_hosts
                    .values()
                    .flat_map(ServerList::names)
                    .map(|name| ("routing.forced_hosts", name)),
            );
        for (field, name) in routes {
            if !self.servers.contains_key(name) {
                errors.push(format!("{field} points to unknown server '{name}'"));
            }
        }
        for (name, server) in self.sorted_servers() {
            if !matches!(
                server.forwarding,
                ForwardingMode::Velocity | ForwardingMode::Vine
            ) {
                continue;
            }
            let secret = server.secret.as_deref().map(str::trim).unwrap_or_default();
            if secret.is_empty() {
                errors.push(format!(
                    "server '{name}' uses {:?} forwarding but has no secret configured",
                    server.forwarding
                ));
            } else if secret == LEGACY_PLACEHOLDER_SECRET {
                errors.push(format!(
                    "server '{name}' still uses the default placeholder forwarding secret; replace it with a random value"
                ));
            }
        }
        self.plugins.validate(&mut errors);
        self.bedrock.validate(&mut errors);
        match errors.len() {
            0 => Ok(()),
            1 => Err(errors.remove(0)),
            n => Err(format!("{n} problems:\n  - {}", errors.join("\n  - "))),
        }
    }

    /// Settings that work but are likely not what was meant
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.server.online_mode {
            for (name, server) in self.sorted_servers() {
                if server.forwarding == ForwardingMode::None {
                    warnings.push(format!(
                        "Server '{name}' has forwarding = \"none\", so it sees players with \
                         offline-mode UUIDs and no skins"
                    ));
                }
            }
        }
        if self.server.kick_existing_players && !self.server.online_mode {
            warnings.push(
                "server.kick_existing_players only works in online mode, where accounts are \
                 verified"
                    .to_string(),
            );
        }
        let security = &self.security;
        let max_packet_size = match security.max_packet_size {
            0 => crate::protocol::codec::MAX_FRAME_LEN,
            size => size,
        };
        if security.max_bytes_per_sec != 0 && security.max_bytes_per_sec < max_packet_size {
            warnings.push(
                "security.max_bytes_per_sec is below security.max_packet_size, so a single large \
                 packet gets a player kicked"
                    .to_string(),
            );
        }
        let tried = &self.routing.try_servers;
        for (i, name) in tried.iter().enumerate() {
            if tried[..i].contains(name) {
                warnings.push(format!("routing.try lists '{name}' more than once"));
            }
        }
        self.plugins.warnings(&mut warnings);
        warnings
    }

    /// Servers by name, so messages come out in the same order every time
    pub fn sorted_servers(&self) -> Vec<(&String, &BackendConfig)> {
        let mut servers: Vec<_> = self.servers.iter().collect();
        servers.sort_by_key(|(name, _)| name.as_str());
        servers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shared_secret_file_is_generated_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = Config::default();
        a.resolve_forwarding_secret(dir.path(), None).unwrap();
        assert!(a.validate().is_ok());

        let path = dir.path().join("forwarding.secret");
        let secret = std::fs::read_to_string(&path).unwrap();
        assert_eq!(secret.len(), 64);
        assert_eq!(a.servers["lobby"].secret.as_deref(), Some(secret.as_str()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let mut b = Config::default();
        b.resolve_forwarding_secret(dir.path(), None).unwrap();
        assert_eq!(b.servers["lobby"].secret, a.servers["lobby"].secret);
    }

    #[test]
    fn test_validate_rejects_placeholder_and_missing_secrets() {
        let mut config = Config::default();
        config.servers.get_mut("lobby").unwrap().secret =
            Some(LEGACY_PLACEHOLDER_SECRET.to_string());
        assert!(config.validate().is_err());

        config.servers.get_mut("lobby").unwrap().secret = Some("  ".to_string());
        assert!(config.validate().is_err());

        config.servers.get_mut("lobby").unwrap().secret = None;
        assert!(config.validate().is_err());

        config.servers.get_mut("lobby").unwrap().forwarding = ForwardingMode::None;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_template_sections_match_their_defaults() {
        // A section left out of vine.toml falls back to these, so they must agree with the file
        let template: toml::Value = toml::from_str(DEFAULT_CONFIG).unwrap();
        let defaults = [
            ("server", toml::Value::try_from(ServerConfig::default())),
            ("motd", toml::Value::try_from(MotdConfig::default())),
            ("security", toml::Value::try_from(SecurityConfig::default())),
            ("routing", toml::Value::try_from(RoutingConfig::default())),
            ("network", toml::Value::try_from(NetworkConfig::default())),
            ("plugins", toml::Value::try_from(PluginConfig::default())),
            (
                "permissions",
                toml::Value::try_from(PermissionsConfig::default()),
            ),
            (
                "bedrock",
                toml::Value::try_from(crate::bedrock::BedrockConfig::default()),
            ),
            (
                "telemetry",
                toml::Value::try_from(TelemetryConfig::default()),
            ),
        ];
        for (section, default) in defaults {
            assert_eq!(template[section], default.unwrap(), "[{section}]");
        }
    }

    #[test]
    fn test_routing_reads_the_older_keys_and_server_lists() {
        let mut routing: RoutingConfig = toml::from_str(
            r#"
            default_server = "lobby"
            fallback_server = "survival"
            [forced_hosts]
            "Play.Example.com." = ["minigames", "lobby"]
            "old.example.com" = "survival"
            "#,
        )
        .unwrap();
        routing.normalize();
        assert_eq!(routing.try_servers, ["lobby", "survival"]);
        assert_eq!(
            routing.servers_for("play.example.com"),
            ["minigames", "lobby"]
        );
        assert_eq!(routing.servers_for("OLD.example.com"), ["survival"]);
        assert_eq!(
            routing.servers_for("other.example.com"),
            ["lobby", "survival"]
        );
        assert_eq!(
            routing.forced_host_firsts()["play.example.com"],
            "minigames"
        );
    }

    #[test]
    fn test_telemetry_config_defaults() {
        let default_config = TelemetryConfig::default();
        assert!(default_config.enabled);
        assert_eq!(
            default_config.endpoint,
            "https://telemetry.pumpkinmc.org/v1/heartbeat"
        );
        assert_eq!(default_config.interval_secs, 300);
        assert!(!default_config.public);
        assert_eq!(default_config.server_name, None);
    }

    #[test]
    fn test_telemetry_toml_deserialization() {
        let toml_str = r#"
            enabled = false
            endpoint = "http://localhost:5000/api/v1/rest/telemetry/heartbeat"
            interval_secs = 120
            public = true
            server_name = "Vine Proxy Hub"
        "#;

        let config: TelemetryConfig = toml::from_str(toml_str).unwrap();
        assert!(!config.enabled);
        assert_eq!(
            config.endpoint,
            "http://localhost:5000/api/v1/rest/telemetry/heartbeat"
        );
        assert_eq!(config.interval_secs, 120);
        assert!(config.public);
        assert_eq!(config.server_name.as_deref(), Some("Vine Proxy Hub"));
    }
}
