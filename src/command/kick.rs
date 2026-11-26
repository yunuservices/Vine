use pumpkin_command::argument_builder::{ArgumentBuilder, argument, command};
use pumpkin_command::argument_types::core::string::StringArgumentType;
use pumpkin_command::context::command_context::CommandContext;
use pumpkin_command::dispatcher::CommandDispatcher as RawCommandDispatcher;
use pumpkin_command::node::{CommandExecutor, CommandExecutorResult};
use tracing::info;

use super::{OnlinePlayers, ProxyCommandSource, command_error, console_only};
use crate::console::{strip_formatting_codes, translate_color_codes};
use crate::i18n::translate;
use crate::session::{PlayerAction, send_reliably};

fn kick(
    context: &CommandContext<ProxyCommandSource>,
    reason: Option<&str>,
) -> CommandExecutorResult {
    let source = &context.source;
    let name = StringArgumentType::get(context, "player")?;
    let session = source
        .session_manager
        .get_session(name)
        .ok_or_else(|| command_error(source.tr("vine.command.send.not_online", &[&name])))?;
    let reason = match reason.map(str::trim).filter(|r| !r.is_empty()) {
        Some(reason) => translate_color_codes(reason),
        None => translate(session.effective_locale(), "vine.command.kick.reason", &[]),
    };
    send_reliably(&session.action_tx, PlayerAction::Disconnect(reason.clone()));
    info!(
        "{} kicked '{}': {}",
        source.sender.name(),
        session.username,
        strip_formatting_codes(&reason)
    );
    source.reply("vine.command.kick.done", &[&session.username]);
    Ok(1)
}

struct KickExecutor;

impl CommandExecutor<ProxyCommandSource> for KickExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        kick(context, None)
    }
}

struct KickWithReasonExecutor;

impl CommandExecutor<ProxyCommandSource> for KickWithReasonExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        kick(context, Some(StringArgumentType::get(context, "reason")?))
    }
}

pub fn register(dispatcher: &mut RawCommandDispatcher<ProxyCommandSource>) {
    dispatcher.register(
        command("kick", "Disconnects a player from the proxy")
            .requires(console_only)
            .then(
                argument("player", StringArgumentType::SingleWord)
                    .suggests(OnlinePlayers)
                    .executes(KickExecutor)
                    .then(
                        argument("reason", StringArgumentType::GreedyPhrase)
                            .executes(KickWithReasonExecutor),
                    ),
            ),
    );
}
