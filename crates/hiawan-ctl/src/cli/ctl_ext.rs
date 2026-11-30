//! Разбор ctl-команд §6 ТЗ, вынесенный из `cli.rs` по лимиту 500 строк.

use super::{Args, CliError, Command};

/// Подкоманды `hiawan-ctl list` (Host List).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListAction {
    Get {
        name: String,
    },
    Save {
        name: String,
        file: String,
        apply: bool,
    },
    FetchUrl {
        url: String,
    },
}
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;

fn num<T: core::str::FromStr>(s: &str) -> Result<T, CliError> {
    s.parse::<T>()
        .map_err(|_| CliError::BadNumber(s.to_string()))
}

/// `None` — команда не относится к расширенным; ошибка — некорректные аргументы.
pub(super) fn parse(cmd: &str, a: &mut Args) -> Result<Option<Command>, CliError> {
    let out = match cmd {
        "apply" => {
            let dry_run = a.flag("--dry-run");
            let spec = a.value("--spec")?;
            a.finish("apply")?;
            Command::Apply { dry_run, spec }
        }
        "status" => {
            a.finish("status")?;
            Command::Status
        }
        "diag" => {
            a.finish("diag")?;
            Command::Diag
        }
        "explain" => {
            let query = a
                .take_first()
                .ok_or(CliError::MissingArg("explain <domain|ip>"))?;
            a.finish("explain")?;
            Command::Explain { query }
        }
        "plugin" => {
            let action = a
                .take_first()
                .ok_or(CliError::MissingArg("plugin <list|remove NAME>"))?;
            match action.as_str() {
                "list" => {
                    a.finish("plugin list")?;
                    Command::PluginList
                }
                "remove" => {
                    let name = a
                        .take_first()
                        .ok_or(CliError::MissingArg("plugin remove <name>"))?;
                    a.finish("plugin remove")?;
                    Command::PluginRemove { name }
                }
                other => return Err(CliError::UnknownCommand(format!("plugin {other}"))),
            }
        }
        "metrics" => {
            a.finish("metrics")?;
            Command::Metrics
        }
        "snapshot" => {
            let action = a
                .take_first()
                .ok_or(CliError::MissingArg("snapshot <save|restore>"))?;
            a.finish("snapshot")?;
            match action.as_str() {
                "save" => Command::SnapshotSave,
                "restore" => Command::SnapshotRestore,
                other => return Err(CliError::UnknownCommand(format!("snapshot {other}"))),
            }
        }
        "rollback" => {
            a.finish("rollback")?;
            Command::Rollback
        }
        "shutdown" => {
            a.finish("shutdown")?;
            Command::Shutdown
        }
        "list" => {
            let action = a
                .take_first()
                .ok_or(CliError::MissingArg("list <get|save|fetch-url>"))?;
            match action.as_str() {
                "get" => {
                    let name = a
                        .take_first()
                        .ok_or(CliError::MissingArg("list get <name>"))?;
                    a.finish("list get")?;
                    Command::List {
                        action: ListAction::Get { name },
                    }
                }
                "save" => {
                    let name = a
                        .take_first()
                        .ok_or(CliError::MissingArg("list save <name>"))?;
                    let file = a
                        .take_first()
                        .ok_or(CliError::MissingArg("list save <name> <file>"))?;
                    let apply = a.flag("--apply");
                    a.finish("list save")?;
                    Command::List {
                        action: ListAction::Save { name, file, apply },
                    }
                }
                "fetch-url" => {
                    let url = a
                        .take_first()
                        .ok_or(CliError::MissingArg("list fetch-url <url>"))?;
                    a.finish("list fetch-url")?;
                    Command::List {
                        action: ListAction::FetchUrl { url },
                    }
                }
                other => return Err(CliError::UnknownCommand(format!("list {other}"))),
            }
        }
        "rpc" => {
            let method = a.take_first().ok_or(CliError::MissingArg("rpc <method>"))?;
            let params = a.value("--params")?;
            a.finish("rpc")?;
            if method.is_empty()
                || !method
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
            {
                return Err(CliError::UnknownCommand(method));
            }
            Command::Rpc { method, params }
        }
        "events" => {
            let limit = a
                .value("--limit")?
                .map(|s| num::<usize>(&s))
                .transpose()?
                .unwrap_or(32);
            a.finish("events")?;
            Command::Events { limit }
        }
        _ => return Ok(None),
    };
    Ok(Some(out))
}
