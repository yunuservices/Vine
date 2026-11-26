use std::collections::BTreeMap;
use std::sync::Arc;

use std::time::{SystemTime, UNIX_EPOCH};

use pumpkin_command::Requirement;
use pumpkin_command::argument_builder::{ArgumentBuilder, argument, command, literal};
use pumpkin_command::argument_types::core::string::StringArgumentType;
use pumpkin_command::context::command_context::CommandContext;
use pumpkin_command::dispatcher::CommandDispatcher as RawCommandDispatcher;
use pumpkin_command::node::{CommandExecutor, CommandExecutorResult};
use serde::{Deserialize, Serialize};

use super::{CommandRuntime, ProxyCommandSource, command_error, console_only, format_duration};
use crate::protocol::ProtocolVersion;
use crate::protocol::text::parse_message;
use crate::telemetry::{
    HEADER_PUBLIC_KEY, HEADER_SIGNATURE, HEADER_TIMESTAMP, ProxyBackendTelemetryInfo,
    TelemetryClient, build_live_heartbeat_payload, normalize_ed25519_pubkey_hex,
    probe_backends_telemetry, resolve_identity_key, sign_telemetry_payload,
};

const DEFAULT_ACCOUNTS_URL: &str = "https://accounts.pumpkinmc.org";
const ACCOUNTS_URL_ENV: &str = "PUMPKIN_ACCOUNTS_URL";

const INFO_PERMISSION: &str = "vine.command.vine";
const RELOAD_PERMISSION: &str = "vine.command.reload";
const PLUGINS_PERMISSION: &str = "vine.command.plugins";

fn check(source: &ProxyCommandSource, permission: &str) -> Result<(), CommandExecutorResult> {
    if source.has_permission(permission) {
        Ok(())
    } else {
        Err(Err(command_error(
            source.tr("vine.command.no_permission", &[&permission]),
        )))
    }
}

struct InfoExecutor {
    runtime: Arc<CommandRuntime>,
}

impl CommandExecutor<ProxyCommandSource> for InfoExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        if let Err(denied) = check(&context.source, INFO_PERMISSION) {
            return denied;
        }
        let source = context.source.clone();
        let runtime = self.runtime.clone();
        tokio::spawn(async move {
            let config = &source.config;
            let plugins = match runtime.plugin_manager() {
                Some(manager) => manager.plugin_list().await.len(),
                None => 0,
            };
            let bedrock = if config.bedrock.enabled {
                source.tr(
                    "vine.command.vine.bedrock",
                    &[
                        &config.bedrock.version_name,
                        &config.bedrock.protocol_version,
                        &config.bedrock.bind_address,
                    ],
                )
            } else {
                source.tr("vine.command.vine.off", &[])
            };
            let telemetry = match (config.telemetry.enabled, config.telemetry.public) {
                (false, _) => source.tr("vine.command.vine.off", &[]),
                (true, false) => source.tr("vine.command.vine.telemetry", &[]),
                (true, true) => source.tr("vine.command.vine.telemetry_public", &[]),
            };
            source.reply(
                "vine.command.vine.info",
                &[
                    &env!("CARGO_PKG_VERSION"),
                    &ProtocolVersion::supported_range(),
                    &config.server.allowed_versions(),
                    &bedrock,
                    &source.session_manager.count(),
                    &config.motd.max_players,
                    &config.servers.len(),
                    &config.routing.first_server(),
                    &plugins,
                    &telemetry,
                    &format_duration(runtime.uptime()),
                ],
            );
        });
        Ok(1)
    }
}

struct ServersExecutor;

impl CommandExecutor<ProxyCommandSource> for ServersExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        let source = &context.source;
        if let Err(denied) = check(source, INFO_PERMISSION) {
            return denied;
        }
        let mut online: BTreeMap<String, usize> = BTreeMap::new();
        for session in source.session_manager.list_sessions() {
            *online.entry(session.current_server).or_default() += 1;
        }
        let config = &source.config;
        let lines = config
            .sorted_servers()
            .into_iter()
            .map(|(name, server)| {
                let mut tags = String::new();
                if let Some(i) = config.routing.try_servers.iter().position(|n| n == name) {
                    tags.push_str(&source.tr("vine.command.vine.server_tried", &[&(i + 1)]));
                }
                if server.public_key.is_some() {
                    tags.push_str(&source.tr("vine.command.vine.server_key", &[]));
                }
                source.tr(
                    "vine.command.vine.server",
                    &[
                        name,
                        &server.address,
                        &format!("{:?}", server.forwarding).to_ascii_lowercase(),
                        &online.get(name).copied().unwrap_or(0),
                        &tags,
                    ],
                )
            })
            .collect::<Vec<_>>();
        source.reply(
            "vine.command.vine.servers",
            &[&lines.len(), &lines.join("\n")],
        );
        Ok(lines.len() as i32)
    }
}

struct ReloadExecutor {
    runtime: Arc<CommandRuntime>,
}

impl CommandExecutor<ProxyCommandSource> for ReloadExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        let source = &context.source;
        if let Err(denied) = check(source, RELOAD_PERMISSION) {
            return denied;
        }
        match self.runtime.reload_config() {
            Ok(config) => {
                source.reply(
                    "vine.command.vine.reloaded",
                    &[&config.servers.len(), &config.routing.first_server()],
                );
                Ok(1)
            }
            Err(e) => Err(command_error(
                source.tr("vine.command.vine.reload_failed", &[&e]),
            )),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct ServerLinkInitRequest {
    server_name: String,
    server_type: String,
    server_version: String,
    minecraft_version: String,
    os: String,
    arch: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    backends: Vec<ProxyBackendTelemetryInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upstream_public_key: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct ServerLinkInitResponse {
    code: String,
    link_url: String,
    expires_in_secs: u64,
}

#[derive(Deserialize)]
struct ApiErrorBody {
    error: String,
}

/// Where link codes are asked for: `PUMPKIN_ACCOUNTS_URL`, else next to a self-hosted telemetry
/// endpoint, else Pumpkin Account
fn link_init_url(telemetry_endpoint: &str) -> String {
    if let Ok(url) = std::env::var(ACCOUNTS_URL_ENV) {
        let url = url.trim().trim_end_matches('/');
        if !url.is_empty() {
            return format!("{url}/api/user/servers/link/init");
        }
    }
    let endpoint = telemetry_endpoint.trim().trim_end_matches('/');
    if !endpoint.contains("telemetry.pumpkinmc.org")
        && let Some(prefix) = endpoint.strip_suffix("/heartbeat")
    {
        return format!("{prefix}/link/init");
    }
    format!("{DEFAULT_ACCOUNTS_URL}/api/user/servers/link/init")
}

/// The name the proxy is linked under: the one given, else `telemetry.server_name`, else the
/// first line of the server list text
fn link_server_name(given: Option<&str>, configured: Option<&str>, motd: &str) -> String {
    let motd = parse_message(motd.lines().next().unwrap_or_default()).get_text();
    [given, configured, Some(motd.as_str())]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|name| !name.is_empty())
        .unwrap_or("Vine Proxy")
        .to_string()
}

async fn request_server_link(
    signing_key: &ed25519_dalek::SigningKey,
    telemetry_endpoint: &str,
    request: &ServerLinkInitRequest,
) -> Result<ServerLinkInitResponse, String> {
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string();
    let (public_key, signature) = sign_telemetry_payload(signing_key, &timestamp, &body);
    let client = crate::telemetry::http_client().map_err(|e| e.to_string())?;
    let url = link_init_url(telemetry_endpoint);
    let response = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header(HEADER_PUBLIC_KEY, public_key)
        .header(HEADER_SIGNATURE, signature)
        .header(HEADER_TIMESTAMP, timestamp)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(response
            .json::<ApiErrorBody>()
            .await
            .map_or_else(|_| format!("HTTP {status}"), |body| body.error));
    }
    response
        .json::<ServerLinkInitResponse>()
        .await
        .map_err(|e| e.to_string())
}

struct LinkExecutor {
    runtime: Arc<CommandRuntime>,
}

impl CommandExecutor<ProxyCommandSource> for LinkExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        let name = StringArgumentType::get(context, "name")
            .ok()
            .map(str::to_string);
        let source = context.source.clone();
        let runtime = self.runtime.clone();
        source.reply("vine.command.vine.linking", &[]);
        tokio::spawn(async move {
            let config = source.config.clone();
            let signing_key = resolve_identity_key();
            let own_key = hex::encode(signing_key.verifying_key().to_bytes());
            let backends = if config.telemetry.enabled {
                let plugin_manager = runtime.plugin_manager();
                let payload = build_live_heartbeat_payload(
                    &config,
                    &source.session_manager,
                    plugin_manager.as_deref(),
                    &signing_key,
                )
                .await;
                if let Ok(http) = crate::telemetry::http_client() {
                    let client = TelemetryClient::new(
                        signing_key.clone(),
                        http,
                        config.telemetry.endpoint.clone(),
                    );
                    let _ = client.send_heartbeat(&payload).await;
                }
                payload.backends
            } else {
                probe_backends_telemetry(&config, Some(&source.session_manager), Some(&own_key))
                    .await
            };
            let backend_count = backends.len();
            let request = ServerLinkInitRequest {
                server_name: link_server_name(
                    name.as_deref(),
                    config.telemetry.server_name.as_deref(),
                    &config.motd.text,
                ),
                server_type: "vine".to_string(),
                server_version: env!("CARGO_PKG_VERSION").to_string(),
                minecraft_version: ProtocolVersion::latest().name(),
                os: crate::telemetry::host_os(),
                arch: std::env::consts::ARCH.to_string(),
                backends,
                upstream_public_key: config
                    .telemetry
                    .upstream_public_key
                    .as_deref()
                    .and_then(|key| normalize_ed25519_pubkey_hex(key, Some(&own_key))),
            };
            match request_server_link(&signing_key, &config.telemetry.endpoint, &request).await {
                Ok(link) => {
                    let minutes = link.expires_in_secs.div_ceil(60);
                    source.reply(
                        "vine.command.vine.link",
                        &[&link.code, &minutes, &link.link_url, &own_key],
                    );
                    if backend_count > 0 {
                        source.reply("vine.command.vine.link_backends", &[&backend_count]);
                    }
                    if !config.telemetry.enabled {
                        source.reply("vine.command.vine.link_telemetry_off", &[]);
                    }
                }
                Err(e) => source.reply("vine.command.vine.link_failed", &[&e]),
            }
        });
        Ok(1)
    }
}

pub fn register(
    dispatcher: &mut RawCommandDispatcher<ProxyCommandSource>,
    runtime: Arc<CommandRuntime>,
) {
    dispatcher.register(
        command("vine", "Shows the proxy's state and manages it")
            .requires(|source: &ProxyCommandSource| {
                [INFO_PERMISSION, RELOAD_PERMISSION, PLUGINS_PERMISSION]
                    .into_iter()
                    .any(|permission| source.has_permission(permission))
            })
            .executes(InfoExecutor {
                runtime: runtime.clone(),
            })
            .then(
                literal("info")
                    .requires(Requirement::from(INFO_PERMISSION))
                    .executes(InfoExecutor {
                        runtime: runtime.clone(),
                    }),
            )
            .then(
                literal("version")
                    .requires(Requirement::from(INFO_PERMISSION))
                    .executes(InfoExecutor {
                        runtime: runtime.clone(),
                    }),
            )
            .then(
                literal("servers")
                    .requires(Requirement::from(INFO_PERMISSION))
                    .executes(ServersExecutor),
            )
            .then(
                literal("reload")
                    .requires(Requirement::from(RELOAD_PERMISSION))
                    .executes(ReloadExecutor {
                        runtime: runtime.clone(),
                    }),
            )
            .then(
                literal("link")
                    .requires(console_only)
                    .executes(LinkExecutor {
                        runtime: runtime.clone(),
                    })
                    .then(
                        argument("name", StringArgumentType::GreedyPhrase)
                            .executes(LinkExecutor { runtime }),
                    ),
            ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_server_name_precedence_and_motd_stripping() {
        assert_eq!(
            link_server_name(Some("  My Network "), Some("Telemetry"), "§aMOTD"),
            "My Network"
        );
        assert_eq!(
            link_server_name(Some("   "), Some("Telemetry Hub"), "§aMOTD"),
            "Telemetry Hub"
        );
        assert_eq!(
            link_server_name(None, None, "§a§lVine §7» §fProxy\nsecond line"),
            "Vine » Proxy"
        );
        assert_eq!(link_server_name(None, Some(""), ""), "Vine Proxy");
    }
}
