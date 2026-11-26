use std::sync::Arc;

use pumpkin_command::argument_builder::{ArgumentBuilder, argument, command};
use pumpkin_command::argument_types::core::string::StringArgumentType;
use pumpkin_command::context::command_context::CommandContext;
use pumpkin_command::dispatcher::CommandDispatcher as RawCommandDispatcher;
use pumpkin_command::node::{CommandExecutor, CommandExecutorResult};
use tracing::info;

use super::{CommandRuntime, ProxyCommandSource, console_only};
use crate::console::{strip_formatting_codes, translate_color_codes};
use crate::session::{PlayerAction, send_reliably};

fn end(
    context: &CommandContext<ProxyCommandSource>,
    runtime: &CommandRuntime,
    reason: Option<&str>,
) -> CommandExecutorResult {
    let source = &context.source;
    match reason.map(str::trim).filter(|r| !r.is_empty()) {
        Some(reason) => {
            let reason = translate_color_codes(reason);
            for session in source.session_manager.list_sessions() {
                send_reliably(&session.action_tx, PlayerAction::Disconnect(reason.clone()));
            }
            info!("Shutting down ({})", strip_formatting_codes(&reason));
        }
        None => info!("Shutting down ({})", source.sender.name()),
    }
    runtime.trigger_shutdown();
    Ok(1)
}

struct EndExecutor {
    runtime: Arc<CommandRuntime>,
}

impl CommandExecutor<ProxyCommandSource> for EndExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        end(context, &self.runtime, None)
    }
}

struct EndWithReasonExecutor {
    runtime: Arc<CommandRuntime>,
}

impl CommandExecutor<ProxyCommandSource> for EndWithReasonExecutor {
    fn execute(&self, context: &CommandContext<ProxyCommandSource>) -> CommandExecutorResult {
        let reason = StringArgumentType::get(context, "reason")?;
        end(context, &self.runtime, Some(reason))
    }
}

pub fn register(
    dispatcher: &mut RawCommandDispatcher<ProxyCommandSource>,
    runtime: Arc<CommandRuntime>,
) {
    dispatcher.register_with_aliases(
        command("end", "Disconnects every player and stops the proxy")
            .requires(console_only)
            .executes(EndExecutor {
                runtime: runtime.clone(),
            })
            .then(
                argument("reason", StringArgumentType::GreedyPhrase)
                    .executes(EndWithReasonExecutor { runtime }),
            ),
        &["stop"],
    );
}
