//! Выбор кандидатов и гонка логина FPTN (без сетевых вызовов в тестах).

use super::{DEFAULT_DECOY_SNI, MAX_LOGIN_CANDIDATES};
use std::time::{Duration, Instant};

/// Choose the candidate servers and the reality-mode decoy SNI.
///
/// The decoy must be a DNS name: rustls omits the SNI extension for an IP
/// literal, and the FPTN server has no cached ServerHello for an IP, so a
/// handshake with an IP SNI fails with `no decoy ServerHello`. Upstream uses
/// `google.com` by default (`FPTN_DEFAULT_SNI`).
pub(crate) fn select_login_target_with_strategy(
    cfg: &crate::config::ClientConfig,
    preferred: &str,
    sni: &str,
    strategy: crate::strategy::Strategy,
    rotation: usize,
) -> Result<(Vec<crate::config::ServerInfo>, String), String> {
    let names: Vec<String> = preferred
        .split(',')
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();
    // Ядро гонки логина должно видеть ВСЕ серверы из токена: стратегийный
    // window=request только для rotation, а не для ограничения кандидатов.
    // Иначе rolling смотрит лишь на первый (часто мёртвый) узел, хотя upstream
    // гоняет половину списка и находит живой.
    let mut candidates = cfg.selected_servers(&names);
    if candidates.is_empty() {
        return Err("no servers in token".into());
    }
    let step = rotation.saturating_mul(strategy.window()) % candidates.len();
    candidates.rotate_left(step);
    let decoy = if sni.is_empty() {
        DEFAULT_DECOY_SNI.to_string()
    } else {
        sni.to_string()
    };
    Ok((candidates, decoy))
}

pub(crate) fn pick_login_candidates(
    candidates: &[crate::config::ServerInfo],
) -> Vec<crate::config::ServerInfo> {
    candidates
        .iter()
        .take(MAX_LOGIN_CANDIDATES)
        .cloned()
        .collect()
}

/// Race a login against several candidate servers, keeping the first success.
///
/// A single FPTN node may have a dead decoy (no cached ServerHello): trying
/// only `servers[0]` then fails with `no decoy ServerHello` even though other
/// nodes work. Upstream races a random half of the candidates; here we race
/// the whole token, bounded by `MAX_LOGIN_CANDIDATES`.
pub(crate) fn login_race(
    candidates: &[crate::config::ServerInfo],
    sni: &str,
    username: &str,
    password: &str,
    reality: bool,
    timeout: Duration,
    fwmark: u32,
) -> Result<(crate::config::ServerInfo, String), String> {
    // The supervisor caps plugin address space at 16 MB; a default 2 MB
    // thread stack × 18 workers would exhaust it. TLS buffers are heap-based,
    // so a small stack per worker is sufficient.
    const STACK_BYTES: usize = 256 * 1024;
    let picked = pick_login_candidates(candidates);
    let (tx, rx) =
        std::sync::mpsc::channel::<(crate::config::ServerInfo, Result<String, String>)>();
    let mut spawned = 0usize;
    for server in picked {
        let tx = tx.clone();
        let sni = sni.to_string();
        let user = username.to_string();
        let pass = password.to_string();
        if std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn(move || {
                let result = crate::api::login_with_mark(
                    &server.host,
                    server.port,
                    &sni,
                    &user,
                    &pass,
                    reality,
                    timeout,
                    fwmark,
                )
                .map_err(|e| e.to_string());
                let _ = tx.send((server, result));
            })
            .is_ok()
        {
            spawned += 1;
        }
    }
    if spawned == 0 {
        return Err("cannot spawn login workers (address space limit?)".into());
    }
    drop(tx);
    let deadline = Instant::now() + timeout + Duration::from_secs(3);
    let mut last_err = "no servers responded".to_string();
    let mut errors: Vec<String> = Vec::new();
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(remaining) {
            Ok((server, Ok(token))) => return Ok((server, token)),
            Ok((server, Err(e))) => {
                let server_name = server.name.clone();
                let server_host = server.host.clone();
                let server_port = server.port;
                if errors.len() < 8 {
                    errors.push(format!("{server_name}({server_host}:{server_port}): {e}"));
                }
                last_err = e;
            }
            Err(_) => break,
        }
    }
    Err(format!(
        "login failed on all candidates ({}): {} | {last_err}",
        candidates.len(),
        errors.join("; ")
    ))
}
