//! Системная обвязка watchdog MASQUE: проба точки, рестарт демона,
//! ротация портов и fail-open. Чистые решения — в `warp::masque_watchdog`.

use super::common::{fail, sh_quote};
use super::run_shell;
use super::warp_masque_sys::{
    down, load_cfg, masque_bin, up, wait_for_device, MasqueOptions, MASQUE_INIT,
};
use hiawan_ctl::warp::{masque_route, masque_watchdog};
use std::process::Command as Process;

/// Наличие TUN = демон жив (у procd нет отдельного pid-файла).
pub(super) fn tun_present(dev: &str) -> bool {
    Process::new("sh")
        .arg("-c")
        .arg(format!(
            "ip link show dev {} >/dev/null 2>&1",
            sh_quote(dev)
        ))
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Проба точки через демон: возвращает stdout и exit-code.
fn probe_once(opts: &MasqueOptions<'_>) -> (String, i32) {
    let cfg_path = masque_route::daemon_config_path(opts.config);
    let cmd = format!(
        "{} probe --config {} --timeout {}",
        sh_quote(&masque_bin()),
        sh_quote(&cfg_path),
        opts.timeout_sec
    );
    match Process::new("sh").arg("-c").arg(&cmd).output() {
        Ok(out) => (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            out.status.code().unwrap_or(1),
        ),
        Err(e) => {
            eprintln!("hiawan-ctl: MASQUE probe: {e}");
            (String::new(), 1)
        }
    }
}

fn state_file(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn state_fail_open(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v.get("fail_open").and_then(|x| x.as_bool()))
        .unwrap_or(false)
}

fn save_state(path: &str, json: &str) {
    let _ = run_shell("mkdir -p /run/hiawan && chmod 0700 /run/hiawan");
    if let Err(e) = std::fs::write(path, json) {
        eprintln!("hiawan-ctl: MASQUE state: {e}");
    }
}

/// Watchdog MASQUE: проба → рестарт / ротация порта / fail-open. Состояние
/// пишется рядом с профилем и читается `warp masque status`.
pub(super) fn watchdog(opts: &MasqueOptions<'_>) -> i32 {
    let cfg = match load_cfg(opts) {
        Ok(cfg) => cfg,
        Err(e) => return fail(&e),
    };
    let cfg_path = masque_route::daemon_config_path(opts.config);
    let state_path = masque_watchdog::state_path(opts.config);
    let mut fail_open = state_fail_open(&state_file(&state_path));
    let mut failures = 0u32;
    let interval = opts.interval_sec.max(5);
    loop {
        let alive = tun_present(&cfg.dev);
        let (output, rc) = probe_once(opts);
        let probe = masque_watchdog::parse_probe_output(&output, rc);
        failures = if probe.ok {
            0
        } else {
            failures.saturating_add(1)
        };
        let action = masque_watchdog::decide(alive, failures, cfg.port, fail_open);
        let now_fail_open =
            fail_open || matches!(action, masque_watchdog::MasqueWatchdogAction::FailOpen);
        let report =
            masque_watchdog::render_state_json(action, failures, &probe, cfg.port, now_fail_open);
        println!("{report}");
        save_state(&state_path, &report);
        match action {
            masque_watchdog::MasqueWatchdogAction::Healthy => {}
            masque_watchdog::MasqueWatchdogAction::Restart => {
                let _ = run_shell(&format!("{MASQUE_INIT} restart"));
                let _ = wait_for_device(&cfg.dev);
            }
            masque_watchdog::MasqueWatchdogAction::RotatePort(port) => {
                let mut next = cfg.clone();
                next.port = port;
                if let Err(e) = masque_route::save_daemon_config(&cfg_path, &next) {
                    return fail(&e.to_string());
                }
                let mut ropts = *opts;
                ropts.port = Some(port);
                let _ = down(&ropts);
                let rc = up(&ropts);
                if rc != 0 {
                    eprintln!("hiawan-ctl: MASQUE roam на порт {port} неудачен rc={rc}");
                }
                failures = 0;
            }
            masque_watchdog::MasqueWatchdogAction::FailOpen => {
                if !fail_open {
                    let _ = down(opts);
                }
            }
        }
        fail_open = now_fail_open;
        if opts.once {
            return 0;
        }
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
}
