//! Разбор ctl-команд §6 ТЗ, вынесенный из `cli.rs` по лимиту 500 строк.

use super::{Args, CliError, Command};
use alloc::format;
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
        "rpc" => {
            let method = a.take_first().ok_or(CliError::MissingArg("rpc <method>"))?;
            let params = a.value("--params")?;
            a.finish("rpc")?;
            if method.is_empty()
                || !method
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_')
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
