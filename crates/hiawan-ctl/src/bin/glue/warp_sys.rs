//! Системная обвязка WARP: внешние `wg/awg`, `ip`, `nft`, `curl`.
//! Чистая логика (рендер команд, парсинг, watchdog) — в `hiawan_ctl::warp`.

use super::common::fail;
use super::run_shell;
use hiawan_ctl::cli::{self, WarpAction};
use hiawan_ctl::warp;
use std::path::Path;
use std::process::Command as Process;

pub(super) struct WarpOptions<'a> {
    pub license: Option<&'a str>,
    /// Файл с лицензией (0600) — приоритетнее `--license`, не светится в argv.
    pub license_file: Option<&'a str>,
    pub obfuscation: bool,
    pub apply: bool,
    pub once: bool,
    pub interval_sec: u64,
    pub endpoint_ip: Option<&'a str>,
}

/// Лицензия из файла 0600 приоритетнее `--license` (тот виден в `ps`).
fn resolve_license(opts: &WarpOptions<'_>) -> Result<Option<String>, String> {
    if let Some(path) = opts.license_file {
        let text = std::fs::read_to_string(path).map_err(|e| format!("лицензия: {e}"))?;
        let key = text.trim();
        if key.is_empty() {
            return Err("пустой файл лицензии".to_string());
        }
        return Ok(Some(key.to_string()));
    }
    if opts.license.is_some() {
        eprintln!(
            "hiawan-ctl: WARNING: --license виден в argv других процессов; используйте --license-file"
        );
    }
    Ok(opts.license.map(|s| s.to_string()))
}

/// Первая строка `ip -4 route show default` → (`dev`, `via`). В отличие от
/// старых хардкодов `eth0`/`192.168.1.1`, берёт реальный WAN-интерфейс
/// (на роутере это `eth0.2`/PPPoE), чтобы endpoint-маршрут WARP не завернул
/// туннель в себя и не ломался на другом шлюзе.
fn current_default_route() -> Option<(String, Option<String>)> {
    let out = Process::new("sh")
        .arg("-c")
        .arg("ip -4 route show default 2>/dev/null | head -n 1")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    warp::masque_route::parse_ipv4_default_route(line.trim())
}

fn detect_wan_dev() -> String {
    std::env::var("HIAWAN_WAN_DEV")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| current_default_route().map(|(dev, _)| dev))
        .unwrap_or_else(|| "wan".to_string())
}

/// Пустая строка означает «без via» (PPPoE/point-to-point).
fn detect_wan_gw() -> String {
    std::env::var("HIAWAN_WAN_GW")
        .ok()
        .or_else(|| current_default_route().and_then(|(_, via)| via))
        .unwrap_or_default()
}

pub(super) fn warp_cmd(action: WarpAction, profile_path: &str, opts: WarpOptions<'_>) -> i32 {
    // Читаем лицензию до destructuring: `--license-file` не должен светить ключ
    // в argv, а старый флаг --license получает предупреждение.
    let license = match resolve_license(&opts) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("hiawan-ctl: {e}");
            return 1;
        }
    };
    let mut secrets = match super::SecretHeaders::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("hiawan-ctl: {e}");
            return 1;
        }
    };
    let WarpOptions {
        license: _,
        license_file: _,
        obfuscation,
        apply,
        once,
        interval_sec,
        endpoint_ip,
    } = opts;
    match action {
        WarpAction::Status => match warp::load_profile(profile_path) {
            Ok(p) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&warp::profile_public_json(&p))
                        .unwrap_or_default()
                );
                0
            }
            Err(e) => {
                eprintln!("hiawan-ctl: {e}");
                1
            }
        },
        WarpAction::Scan => {
            let pool = warp::EndpointPool::default_pool();
            let mut hosts: Vec<String> = Vec::new();
            for h in warp::DEFAULT_WARP_HOSTS {
                hosts.push((*h).to_string());
            }
            println!(
                "{}",
                serde_json::json!({ "hosts": hosts, "endpoints": pool.len() })
            );
            0
        }
        WarpAction::Up | WarpAction::Down => {
            let p = match warp::load_profile(profile_path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("hiawan-ctl: {e}");
                    return 1;
                }
            };
            let awg_available = Path::new(super::AWG_MODULE).exists()
                || std::process::Command::new("sh")
                    .arg("-c")
                    .arg("modprobe amneziawg 2>/dev/null")
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
            let driver = warp::WarpDriver::select(obfuscation, awg_available);
            if action == WarpAction::Up && p.endpoints.is_empty() {
                eprintln!("hiawan-ctl: в профиле нет endpoints (перерегистрируйте устройство)");
                return 1;
            }
            let commands = if action == WarpAction::Up {
                let wan_dev = detect_wan_dev();
                let wan_gw = detect_wan_gw();
                let mut v = warp::render_interface_commands(&p, driver);
                v.extend(warp::render_anti_loop_rules(&p, &wan_dev, &wan_gw, driver));
                v.extend(warp::render_firewall_commands(true));
                v
            } else {
                let mut v = warp::render_warp_down_commands(Some(&p));
                v.extend(warp::render_firewall_commands(false));
                v
            };
            for cmd in commands {
                if apply {
                    let rc = run_shell(&cmd);
                    if rc != 0 {
                        return rc;
                    }
                } else {
                    println!("{cmd}");
                }
            }
            0
        }
        WarpAction::Register => {
            let (private_b64, public_b64) = match warp::generate_keypair() {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("hiawan-ctl: {e}");
                    return 1;
                }
            };
            // API ждёт RFC3339; `y` проходит не на всех путях/реле.
            let tos = Process::new("date")
                .args(["-u", "+%Y-%m-%dT%H:%M:%S.000Z"])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "y".to_string());
            if !apply {
                for prefix in warp::WARP_REG_PREFIXES {
                    let req = warp::build_register_request_for_prefix(prefix, &public_b64, &tos);
                    let curl = match super::secure_curl_request(&req, endpoint_ip, &mut secrets) {
                        Ok(c) => c,
                        Err(e) => return fail(&e),
                    };
                    println!("# try {prefix}");
                    println!("{curl}");
                }
                return 0;
            }

            // Временный bypass для curl: процесс curl не ставит HIAWAN_BYPASS_BIT,
            // поэтому при активном steerd его исходящие пакеты могут попасть в NFQUEUE.
            let bypass_ips: Vec<&str> = if let Some(ip) = endpoint_ip {
                vec![ip]
            } else {
                vec![
                    "172.66.3.170",
                    "162.159.143.174",
                    "162.159.192.1",
                    "162.159.193.1",
                    "188.114.96.1",
                ]
            };
            let add_bypass = || {
                for ip in &bypass_ips {
                    // Правило целиком в одинарных кавычках: `(`/`)` иначе разбирает sh.
                    let _ = run_shell(&format!(
                        "nft insert rule inet hiawan output 'ip daddr {ip} ct mark set (ct mark & 0x0000ffff) | {:#010x} comment \"hiawan-warp-register-bypass\"' 2>/dev/null || true",
                        hiawan_core::mark::HIAWAN_BYPASS_BIT
                    ));
                }
            };
            let del_bypass = || {
                let _ = run_shell("nft -a list chain inet hiawan output 2>/dev/null | awk '/comment \"hiawan-warp-register-bypass\"/{for(i=1;i<=NF;i++) if($i==\"handle\") print $(i+1)}' | while read -r h; do nft delete rule inet hiawan output handle $h; done");
            };

            let mut last_err = String::from("no response");
            let mut last_status: Option<u16> = None;
            let mut profile: Option<warp::WarpProfile> = None;
            let mut used_prefix: Option<String> = None;
            for prefix in warp::WARP_REG_PREFIXES {
                let req = warp::build_register_request_for_prefix(prefix, &public_b64, &tos);
                let curl = match super::secure_curl_request(&req, endpoint_ip, &mut secrets) {
                    Ok(c) => c,
                    Err(e) => return fail(&e),
                };
                add_bypass();
                let result = Process::new("sh").arg("-c").arg(&curl).output();
                del_bypass();
                match result {
                    Ok(out) => {
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let (body, status) = cli::parse_curl_http_output(&stdout);
                        last_status = status;
                        let curl_ok = out.status.success();
                        if !curl_ok || warp::should_fallback_register(status, curl_ok) {
                            // В ответе/reg есть токен — в журнал его писать нельзя.
                            last_err = format!(
                                "prefix={prefix} status={:?} curl_ok={curl_ok} stderr={stderr}",
                                status
                            );
                            eprintln!("hiawan-ctl: register fallback: {last_err}");
                            continue;
                        }
                        let mut p = match warp::parse_register_response(body) {
                            Ok(p) => p,
                            Err(e) => {
                                last_err =
                                    format!("prefix={prefix} status={:?} parse: {e}", status);
                                eprintln!("hiawan-ctl: register fallback: {last_err}");
                                continue;
                            }
                        };
                        p.private_key = private_b64.clone();
                        // POST/reg создаёт устройство с warp_enabled=false: без PATCH
                        // рукопожатие есть, а данные Cloudflare отбрасывает (steer/wbreg.c).
                        let enable = warp::build_enable_request(prefix, &p);
                        let enable_curl =
                            match super::secure_curl_request(&enable, endpoint_ip, &mut secrets) {
                                Ok(c) => c,
                                Err(e) => {
                                    eprintln!("hiawan-ctl: {e}");
                                    break;
                                }
                            };
                        // Устройство уже создано: при сбое PATCH повторяем именно его,
                        // а не POST на другой префикс (иначе останется «мёртвое» устройство).
                        let mut enabled_ok = false;
                        for attempt in 1..=3 {
                            add_bypass();
                            let enabled = Process::new("sh").arg("-c").arg(&enable_curl).output();
                            del_bypass();
                            enabled_ok = match enabled {
                                Ok(out) => {
                                    let text = String::from_utf8_lossy(&out.stdout);
                                    let (body, status) = cli::parse_curl_http_output(&text);
                                    warp::parse_enable_response(body, status)
                                }
                                Err(e) => {
                                    last_err = format!("prefix={prefix} enable exec: {e}");
                                    false
                                }
                            };
                            if enabled_ok {
                                break;
                            }
                            eprintln!(
                                "hiawan-ctl: register enable failed: prefix={prefix} attempt={attempt}"
                            );
                        }
                        if !enabled_ok {
                            break;
                        }
                        profile = Some(p);
                        used_prefix = Some(prefix.to_string());
                        break;
                    }
                    Err(e) => {
                        last_err = format!("prefix={prefix} exec: {e}");
                        eprintln!("hiawan-ctl: register fallback: {last_err}");
                        continue;
                    }
                }
            }

            let Some(mut p) = profile else {
                eprintln!(
                    "hiawan-ctl: register failed after all prefixes; last_status={:?}; {last_err}",
                    last_status
                );
                return 1;
            };

            if let Some(lic) = license.as_deref() {
                let prefix = used_prefix.as_deref().unwrap_or(warp::WARP_REG_PATH);
                let token = p.access_token.clone();
                let mut send =
                    |req: &warp::HttpRequest| -> Result<warp::HttpReply, warp::WarpError> {
                        let curl = super::secure_curl_request(req, endpoint_ip, &mut secrets)
                            .map_err(|_| warp::WarpError::Io("license curl"))?;
                        add_bypass();
                        let out = Process::new("sh").arg("-c").arg(&curl).output();
                        del_bypass();
                        let out = out.map_err(|_| warp::WarpError::Io("license exec"))?;
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        let (body, status) = cli::parse_curl_http_output(&stdout);
                        Ok(warp::HttpReply {
                            status: status.unwrap_or(0),
                            body: body.to_string(),
                        })
                    };
                match warp::activate_license(&mut p, prefix, lic, &token, &mut send) {
                    Ok(s) => println!(
                        "OK: WAR+ account_type={} warp_plus={}",
                        s.account_type, s.warp_plus
                    ),
                    Err(e) => eprintln!("hiawan-ctl: WAR+ license: {e}"),
                }
            }
            match warp::save_profile(profile_path, &p) {
                Ok(()) => {
                    println!("OK: {profile_path} (0600)");
                    0
                }
                Err(e) => {
                    eprintln!("hiawan-ctl: {e}");
                    1
                }
            }
        }
        WarpAction::Watchdog => {
            let p = match warp::load_profile(profile_path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("hiawan-ctl: {e}");
                    return 1;
                }
            };
            let awg_available = Path::new(super::AWG_MODULE).exists()
                || std::process::Command::new("sh")
                    .arg("-c")
                    .arg("modprobe amneziawg 2>/dev/null")
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
            let driver = warp::WarpDriver::select(obfuscation, awg_available);
            let mut pool = warp::EndpointPool::default_pool();
            let mut probe_failures = 0u32;
            let interval = interval_sec.max(5);
            loop {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let hs_cmd = warp::render_latest_handshake_cmd(driver);
                let hs_out = Process::new("sh").arg("-c").arg(&hs_cmd).output().ok();
                let last_hs = hs_out
                    .as_ref()
                    .and_then(|o| std::str::from_utf8(&o.stdout).ok())
                    .and_then(warp::parse_latest_handshake);
                let probe_cmd = warp::render_probe_cmd();
                let probe = Process::new("sh").arg("-c").arg(&probe_cmd).output().ok();
                let probe_ok = probe
                    .as_ref()
                    .map(|o| {
                        warp::probe_ok(
                            std::str::from_utf8(&o.stdout).unwrap_or(""),
                            o.status.code().unwrap_or(1),
                        )
                    })
                    .unwrap_or(false);
                if probe_ok {
                    probe_failures = 0;
                } else {
                    probe_failures = probe_failures.saturating_add(1);
                }
                let (age, need) = warp::watchdog_decide(now, last_hs, probe_failures);
                let action = if need {
                    warp::watchdog_tick(age, probe_failures, &mut pool)
                } else {
                    warp::WatchdogAction::Healthy
                };
                let ep = pool.current().map(|e| e.address()).unwrap_or_default();
                println!(
                    "{}",
                    serde_json::json!({
                        "action": format!("{:?}", action),
                        "handshake_age_sec": age,
                        "probe_ok": probe_ok,
                        "probe_failures": probe_failures,
                        "endpoint": ep,
                    })
                );
                if need && apply {
                    if let Some(next) = pool.current().cloned() {
                        let roam = warp::render_endpoint_roam(&p, &next, driver);
                        let rc = run_shell(&roam);
                        if rc != 0 {
                            eprintln!("hiawan-ctl: roam failed rc={rc}");
                        }
                    }
                }
                if once {
                    return 0;
                }
                std::thread::sleep(std::time::Duration::from_secs(interval));
            }
        }
    }
}
