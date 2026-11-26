use pumpkin_command::Requirement;
use pumpkin_command::argument_builder::{ArgumentBuilder, argument, command};
use pumpkin_command::argument_types::core::string::StringArgumentType;
use pumpkin_command::context::command_context::CommandContext;
use pumpkin_command::dispatcher::CommandDispatcher as RawCommandDispatcher;
use pumpkin_command::node::{CommandExecutor, CommandExecutorResult};
use tracing::info;

use super::{ProxyCommandSource, command_error};
use crate::console::{strip_formatting_codes, translate_color_codes};
use crate::i18n::translate;
use crate::protocol::text::parse_message;
use crate::session::PlayerAction;

const PERMISSION: &str = "vine.command.alert";

struct AlertExecutor;

impl CommandExecutor<ProxyCommandSource> for AlertExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        let source = &context.source;
        if !source.has_permission(PERMISSION) {
            return Err(command_error(
                source.tr("vine.command.no_permission", &[&PERMISSION]),
            ));
        }
        let message = translate_color_codes(StringArgumentType::get(context, "message")?.trim());
        if message.is_empty() {
            return Err(command_error(source.tr("vine.command.alert.empty", &[])));
        }

        let sessions = source.session_manager.list_sessions();
        for session in &sessions {
            let text = translate(
                session.effective_locale(),
                "vine.command.alert.format",
                &[&message],
            );
            let _ = session
                .action_tx
                .try_send(PlayerAction::Message(parse_message(&text)));
        }
        info!(
            "[Alert by {}] {}",
            source.sender.name(),
            strip_formatting_codes(&message)
        );
        source.reply("vine.command.alert.sent", &[&sessions.len()]);
        Ok(sessions.len() as i32)
    }
}

pub fn register(dispatcher: &mut RawCommandDispatcher<ProxyCommandSource>) {
    dispatcher.register(
        command("alert", "Broadcasts an alert to every player on the proxy")
            .requires(Requirement::from(PERMISSION))
            .then(argument("message", StringArgumentType::GreedyPhrase).executes(AlertExecutor)),
    );
}
