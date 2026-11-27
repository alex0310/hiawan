//! Применение базового ruleset через штатный netlink-батч `nft -f -`.
//! Перед применением обязательна валидация `nft -c -f -` (dry-run).
//! Модуль живёт только в нетестовом бинаре; чистая логика — в `nft_sync`.

use std::io::Write;
use std::process::{Command, Stdio};

fn run_nft(args: &[&str], text: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("запуск nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| format!("nft stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("nft wait: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "nft {} exit {}: {}",
            args.first().copied().unwrap_or(""),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Валидация + атомарная замена таблицы. Ошибка не проглатывается.
pub(crate) fn apply_ruleset() -> Result<(), String> {
    let text = hiawan_steerd::nft_sync::render_ruleset();
    run_nft(&["-c", "-f", "-"], &text)?;
    run_nft(&["-f", "-"], &text)
}
