use std::net::SocketAddr;
use std::path::Path;
use wasmtime_wasi::sockets::SocketAddrUse;
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxBuilder};

use crate::config::PluginConfig;

/// Allows the plugin to perform DNS resolution (`wasi:sockets/ip-name-lookup`).
pub const NETWORK_DNS: &str = "network.dns";

/// Allows the plugin to use TCP sockets (connect and bind).
pub const NETWORK_TCP: &str = "network.tcp";

/// Allows the plugin to use UDP sockets (connect, send/receive, and bind).
pub const NETWORK_UDP: &str = "network.udp";

/// Allows the plugin to initiate outbound TCP connections.
pub const NETWORK_TCP_CONNECT: &str = "network.tcp.connect";

/// Allows the plugin to bind TCP listeners.
pub const NETWORK_TCP_BIND: &str = "network.tcp.bind";

/// Allows the plugin to connect UDP sockets and send/receive datagrams.
pub const NETWORK_UDP_CONNECT: &str = "network.udp.connect";

/// Allows the plugin to bind UDP sockets to local ports.
pub const NETWORK_UDP_BIND: &str = "network.udp.bind";

/// Allows the plugin to send datagrams on non-connected UDP sockets.
pub const NETWORK_UDP_OUTGOING_DATAGRAM: &str = "network.udp.outgoingdatagram";

/// Restricts all networking permissions to loopback addresses only.
pub const NETWORK_LOOPBACK: &str = "network.loopback";

/// Allows the plugin to make outbound TCP/UDP connections.
pub const NETWORK_OUTBOUND: &str = "network.outbound";

/// Allows the plugin to make outbound HTTP connections (`wasi:http`).
pub const HTTP_OUTBOUND: &str = "http.outbound";

/// Allows the plugin to read files within its private data folder (`data`).
pub const FS_READ_DATA: &str = "fs.read.data";

/// Allows the plugin to read and write files within its private data folder (`data`).
pub const FS_WRITE_DATA: &str = "fs.write.data";

/// Allows the plugin to read all host environment variables.
pub const SYS_ENV: &str = "sys.env";

/// Prefix for allowing specific host environment variables (`"sys.env.<NAME>"`).
pub const SYS_ENV_PREFIX: &str = "sys.env.";

const ALL: &[&str] = &[
    NETWORK_DNS,
    NETWORK_TCP,
    NETWORK_UDP,
    NETWORK_TCP_CONNECT,
    NETWORK_TCP_BIND,
    NETWORK_UDP_CONNECT,
    NETWORK_UDP_BIND,
    NETWORK_UDP_OUTGOING_DATAGRAM,
    NETWORK_LOOPBACK,
    NETWORK_OUTBOUND,
    HTTP_OUTBOUND,
    FS_READ_DATA,
    FS_WRITE_DATA,
    SYS_ENV,
];

#[must_use]
pub fn is_known(permission: &str) -> bool {
    ALL.contains(&permission)
        || permission
            .strip_prefix(SYS_ENV_PREFIX)
            .is_some_and(|name| !name.is_empty())
}

pub struct Sandbox {
    pub wasi: WasiCtx,
    pub http_outbound: bool,
}

/// Builds what a plugin may reach: the permissions it asks for less the blocked ones, and its
/// data folder unless reading it is blocked or the plugin asks for file access without it
pub fn sandbox(
    settings: &PluginConfig,
    name: &str,
    requested: &[String],
    data_folder: &Path,
    guest_data_dir: &str,
) -> Sandbox {
    let plugin_override = settings.overrides.get(name);
    let is_blocked = |permission: &str| {
        settings.blocked_permissions.iter().any(|b| b == permission)
            || plugin_override
                .is_some_and(|o| o.blocked_permissions.iter().any(|b| b == permission))
    };
    let granted: Vec<&String> = requested.iter().filter(|p| !is_blocked(p)).collect();
    let has_permission = |permission: &str| granted.iter().any(|p| *p == permission);

    let mut builder = WasiCtxBuilder::new();
    builder.inherit_stdout().inherit_stderr();
    builder.allow_ip_name_lookup(has_permission(NETWORK_DNS));

    let loopback_only = plugin_override
        .and_then(|o| o.loopback_only)
        .unwrap_or(settings.loopback_only)
        || has_permission(NETWORK_LOOPBACK);
    let socket_policy = socket_policy_for_permissions(has_permission, loopback_only);
    builder.allow_tcp(socket_policy.tcp_connect || socket_policy.tcp_bind);
    builder
        .allow_udp(socket_policy.udp_send || socket_policy.udp_receive || socket_policy.udp_bind);
    builder.socket_addr_check(move |addr, reason| {
        Box::pin(async move { socket_policy.allows(addr, reason) })
    });

    if settings.inherit_env || has_permission(SYS_ENV) {
        builder.inherit_env();
    } else {
        for (key, value) in std::env::vars() {
            if has_permission(&format!("{SYS_ENV_PREFIX}{key}")) {
                builder.env(key, value);
            }
        }
    }
    if let Some(plugin_override) = plugin_override {
        for (key, value) in &plugin_override.environment {
            builder.env(key, value);
        }
    }

    let asks_for_files = requested
        .iter()
        .any(|p| p == FS_READ_DATA || p == FS_WRITE_DATA);
    let may_write = if asks_for_files {
        has_permission(FS_WRITE_DATA)
    } else {
        !is_blocked(FS_WRITE_DATA) && !is_blocked(FS_READ_DATA)
    };
    let may_read = may_write
        || if asks_for_files {
            has_permission(FS_READ_DATA)
        } else {
            !is_blocked(FS_READ_DATA)
        };
    if may_read {
        let perms = if may_write {
            FsPerms::ReadWrite
        } else {
            FsPerms::ReadOnly
        };
        if let Err(e) = std::fs::create_dir_all(data_folder)
            .map_err(wasmtime::Error::from)
            .and_then(|()| builder.preopened_dir(data_folder, guest_data_dir, perms))
        {
            tracing::warn!(
                "Plugin '{}' gets no data folder; '{}' could not be opened: {}",
                name,
                data_folder.display(),
                e
            );
        }
    }

    Sandbox {
        wasi: builder.build(),
        http_outbound: has_permission(HTTP_OUTBOUND),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketPolicy {
    pub tcp_connect: bool,
    pub tcp_bind: bool,
    pub udp_send: bool,
    pub udp_receive: bool,
    pub udp_bind: bool,
    pub loopback_only: bool,
}

impl SocketPolicy {
    #[must_use]
    pub const fn allows(self, addr: SocketAddr, reason: SocketAddrUse) -> bool {
        let implicit_outbound_bind = addr.ip().is_unspecified()
            && addr.port() == 0
            && match reason {
                SocketAddrUse::TcpBind => self.tcp_connect,
                SocketAddrUse::UdpBind => self.udp_send,
                _ => false,
            };

        let operation_allowed = match reason {
            SocketAddrUse::TcpConnect => self.tcp_connect,
            SocketAddrUse::TcpBind => self.tcp_bind || implicit_outbound_bind,
            SocketAddrUse::TcpListen | SocketAddrUse::TcpAccept => self.tcp_bind,
            SocketAddrUse::UdpBind => self.udp_bind || implicit_outbound_bind,
            SocketAddrUse::UdpSend => self.udp_send,
            SocketAddrUse::UdpReceive => self.udp_receive,
        };

        operation_allowed
            && (!self.loopback_only || addr.ip().is_loopback() || implicit_outbound_bind)
    }
}

#[must_use]
pub fn socket_policy_for_permissions(
    has_permission: impl Fn(&str) -> bool,
    loopback_only: bool,
) -> SocketPolicy {
    let network_outbound = has_permission(NETWORK_OUTBOUND);
    let tcp_allowed = has_permission(NETWORK_TCP);
    let udp_allowed = has_permission(NETWORK_UDP);
    let tcp_connect = tcp_allowed || network_outbound || has_permission(NETWORK_TCP_CONNECT);
    let tcp_bind = tcp_allowed || has_permission(NETWORK_TCP_BIND);
    let udp_connected = udp_allowed || network_outbound || has_permission(NETWORK_UDP_CONNECT);
    let udp_bind = udp_allowed || has_permission(NETWORK_UDP_BIND);
    let udp_send = udp_connected || has_permission(NETWORK_UDP_OUTGOING_DATAGRAM);
    let udp_receive = udp_connected || udp_bind;

    SocketPolicy {
        tcp_connect,
        tcp_bind,
        udp_send,
        udp_receive,
        udp_bind,
        loopback_only,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn empty_policy_denies_all_socket_uses() {
        let policy = SocketPolicy::default();
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 25565);
        for use_kind in [
            SocketAddrUse::TcpConnect,
            SocketAddrUse::TcpBind,
            SocketAddrUse::TcpListen,
            SocketAddrUse::TcpAccept,
            SocketAddrUse::UdpBind,
            SocketAddrUse::UdpSend,
            SocketAddrUse::UdpReceive,
        ] {
            assert!(!policy.allows(loopback, use_kind));
        }
    }

    #[test]
    fn loopback_restriction_blocks_public_outbound() {
        let policy = socket_policy_for_permissions(|p| p == NETWORK_OUTBOUND, true);
        let wildcard = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 8080);

        assert!(policy.allows(wildcard, SocketAddrUse::TcpBind));
        assert!(policy.allows(local, SocketAddrUse::TcpConnect));
        assert!(!policy.allows(remote, SocketAddrUse::TcpConnect));
    }
}
