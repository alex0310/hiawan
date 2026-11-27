//! Системная обвязка расширенных ctl-команд §6 ТЗ (без сетевых вызовов ядра).

use super::ctl_request;
use hiawan_ctl::cli::Command;
use hiawan_ctl::emit;
use serde_json::Value;

pub(super) fn handles(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Apply { .. }
            | Command::Status
            | Command::Diag
            | Command::Explain { .. }
            | Command::PluginList
            | Command::PluginRemove { .. }
            | Command::Metrics
            | Command::SnapshotSave
            | Command::SnapshotRestore
            | Command::Rollback
            | Command::Shutdown
            | Command::Events { .. }
    )
}

fn send(method: &str, params: Option<Value>) -> i32 {
    ctl_request(&emit::render_request(method, params))
}

pub(super) fn execute(cmd: Command) -> i32 {
    match cmd {
        Command::Apply { dry_run, spec } => apply(dry_run, spec),
        Command::Status => send("status", None),
        Command::Diag => send("diag", None),
        Command::Explain { query } => send("explain", Some(serde_json::json!({ "query": query }))),
        Command::PluginList => send("plugin.list", None),
        Command::PluginRemove { name } => {
            send("plugin.remove", Some(serde_json::json!({ "name": name })))
        }
        Command::Metrics => send("metrics", None),
        Command::SnapshotSave => send("snapshot.save", None),
        Command::SnapshotRestore => send("snapshot.restore", None),
        Command::Rollback => send("rollback", None),
        Command::Shutdown => send("shutdown", None),
        Command::Events { limit } => send("events", Some(serde_json::json!({ "limit": limit }))),
        _ => 2,
    }
}

/// `apply` без `--dry-run` остаётся обычным методом; с `--spec` путь уходит
/// в параметрах и проверяется демоном (только абсолютный, без `..`).
pub(super) fn apply(dry_run: bool, spec: Option<String>) -> i32 {
    if dry_run {
        let params = spec.map(|p| serde_json::json!({ "spec": p }));
        return send("apply.dryRun", params);
    }
    let req = match spec {
        Some(p) => emit::render_request("apply", Some(serde_json::json!({ "spec": p }))),
        None => emit::render_apply_request(),
    };
    ctl_request(&req)
}
