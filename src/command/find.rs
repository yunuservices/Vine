use pumpkin_command::Requirement;
use pumpkin_command::argument_builder::{ArgumentBuilder, argument, command};
use pumpkin_command::argument_types::core::string::StringArgumentType;
use pumpkin_command::context::command_context::CommandContext;
use pumpkin_command::dispatcher::CommandDispatcher as RawCommandDispatcher;
use pumpkin_command::node::{CommandExecutor, CommandExecutorResult};

use super::{OnlinePlayers, ProxyCommandSource, command_error, format_duration};
use crate::protocol::ProtocolVersion;

const PERMISSION: &str = "vine.command.find";

struct FindExecutor;

impl CommandExecutor<ProxyCommandSource> for FindExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        let source = &context.source;
        if !source.has_permission(PERMISSION) {
            return Err(command_error(
                source.tr("vine.command.no_permission", &[&PERMISSION]),
            ));
        }
        let name = StringArgumentType::get(context, "player")?;
        let session = source
            .session_manager
            .get_session(name)
            .ok_or_else(|| command_error(source.tr("vine.command.send.not_online", &[&name])))?;

        let unknown = source.tr("vine.command.find.unknown", &[]);
        let view_distance = session.view_distance.map_or_else(
            || unknown.clone(),
            |chunks| source.tr("vine.command.find.chunks", &[&chunks]),
        );
        source.reply(
            "vine.command.find.info",
            &[
                &session.username,
                &session.uuid,
                &session.current_server,
                &session.client_ip,
                &ProtocolVersion(session.protocol_version),
                &session.client_brand.as_deref().unwrap_or(unknown.as_str()),
                &session.locale.as_deref().unwrap_or(unknown.as_str()),
                &view_distance,
                &format_duration(session.joined.elapsed()),
            ],
        );
        Ok(1)
    }
}

pub fn register(dispatcher: &mut RawCommandDispatcher<ProxyCommandSource>) {
    dispatcher.register(
        command(
            "find",
            "Shows where an online player is and how they connected",
        )
        .requires(Requirement::from(PERMISSION))
        .then(
            argument("player", StringArgumentType::SingleWord)
                .suggests(OnlinePlayers)
                .executes(FindExecutor),
        ),
    );
}
