//! Применение базового ruleset через штатный netlink-батч `nft -f -`.
//! Перед применением обязательна валидация `nft -c -f -` (dry-run).
//! Модуль живёт только в нетестовом бинаре; чистая логика — в `nft_sync`.

use super::log_info;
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

/// Свежая политика при том же плане: stale элементы DNS fast-path живут 5m
/// и продолжают ставить старый bypass/route_id (например, WAN IP после смены
/// `all` на туннель). Сбрасываем только наборы, не пересоздавая таблицу.
pub(crate) fn flush_route_sets(
    route_ids: &[u8],
    ring: &mut hiawan_core::logbuf::LogRing,
    now: u64,
) {
    for id in route_ids {
        for family in ["hiawan_v4_", "hiawan_v6_"] {
            let set = std::format!("{family}{id}");
            if let Err(e) = Command::new("nft")
                .args(["flush", "set", "inet", "hiawan", &set])
                .output()
            {
                log_info(ring, now, &std::format!("nftset flush {set}: {e}"));
            }
        }
    }
    log_info(ring, now, "nftset: per-route sets flushed after apply");
}

/// Применить ruleset, если план изменился; вернуть новый fingerprint.
pub(crate) fn sync_ruleset(
    previous: Option<u64>,
    plan: &hiawan_core::plan::CompilePlan,
    route_ids: &[u8],
    default_route_id: u8,
    domain_count: usize,
    ring: &mut hiawan_core::logbuf::LogRing,
    now: u64,
) -> Result<u64, String> {
    use hiawan_steerd::nft_sync;
    if nft_sync::needs_update(previous, plan) {
        apply_ruleset(route_ids, default_route_id, domain_count, ring, now)?;
    }
    // `nft -f -` не очищает элементы существующих наборов: stale fast-path
    // записи прежней политики живут до TTL 5m и перекрывают новый маршрут.
    flush_route_sets(route_ids, ring, now);
    Ok(nft_sync::fingerprint(plan))
}

/// Валидация + атомарная замена таблицы. Ошибка не проглатывается.
/// `route_ids` — все маршруты из политики спеки (наборы DNS fast-path и Step 3a).
pub(crate) fn apply_ruleset(
    route_ids: &[u8],
    default_route_id: u8,
    domain_count: usize,
    ring: &mut hiawan_core::logbuf::LogRing,
    now_ms: u64,
) -> Result<(), String> {
    log_info(
        ring,
        now_ms,
        &format!("nftset: доменов={domain_count} route_ids={route_ids:?}"),
    );
    let text = hiawan_steerd::nft_sync::render_ruleset_for_routes(route_ids, default_route_id);
    run_nft(&["-c", "-f", "-"], &text)?;
    run_nft(&["-f", "-"], &text)
}
