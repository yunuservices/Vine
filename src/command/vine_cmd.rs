use std::collections::BTreeMap;
use std::sync::Arc;

use pumpkin_command::Requirement;
use pumpkin_command::argument_builder::{ArgumentBuilder, command, literal};
use pumpkin_command::context::command_context::CommandContext;
use pumpkin_command::dispatcher::CommandDispatcher as RawCommandDispatcher;
use pumpkin_command::node::{CommandExecutor, CommandExecutorResult};

use super::{CommandRuntime, ProxyCommandSource, command_error, format_duration};
use crate::protocol::ProtocolVersion;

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
                    .executes(ReloadExecutor { runtime }),
            ),
    );
}
