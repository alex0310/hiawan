//! Системная обвязка `hiawan-ctl`: UDS-запрос к демону, внешний `curl`,
//! запуск `tools/emu-check.sh`. Вынесена из test-сборки через `cfg(not(test))`.

use hiawan_ctl::cli::{self, Command, EmuAction, WarpAction};
use hiawan_ctl::{emit, warp};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command as Process, Stdio};

const EMU_CHECK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/emu-check.sh");
const AWG_MODULE: &str = "/lib/modules/amneziawg.ko";

pub fn execute(cmd: Command) -> i32 {
    match cmd {
        Command::EmitNft { route_id, check } => {
            let text = match route_id {
                Some(id) => emit::emit_nft_with_sets(id),
                None => emit::emit_nft(),
            };
            if check {
                check_nft(&text)
            } else {
                println!("{text}");
                0
            }
        }
        Command::EmitIpRules { v4_table, v6_table } => {
            let rules = emit::emit_ip_rules(&[(1, v4_table, 1000), (2, v6_table, 1010)]);
            for rule in rules {
                println!("{rule}");
            }
            0
        }
        Command::Logs { min_level, limit } => ctl_logs(min_level, limit),
        Command::Apply => ctl_apply(),
        Command::UpstreamAdd {
            uri,
            spec,
            detour,
            bootstrap,
            sni,
            ipv4_only,
            ipv6_only,
        } => upstream_add(
            &uri,
            &spec,
            detour.as_deref(),
            bootstrap.as_deref(),
            sni.as_deref(),
            ipv4_only,
            ipv6_only,
        ),
        Command::UpstreamRefresh {
            spec,
            bootstrap,
            ipv4_only,
            ipv6_only,
        } => upstream_refresh(&spec, bootstrap.as_deref(), ipv4_only, ipv6_only),
        Command::Warp {
            action,
            profile,
            license,
            obfuscation,
            apply,
        } => warp_cmd(action, &profile, license.as_deref(), obfuscation, apply),
        Command::Emu {
            action,
            profile,
            json,
            passthrough,
        } => emu_cmd(action, profile.as_deref(), json, &passthrough),
        Command::Help => {
            println!("{}", cli::usage());
            0
        }
        Command::Version => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            0
        }
    }
}

/// JSON-RPC `get_logs` к ring-buffer в `steerd` (§26).
fn rpc(request: &str, socket: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(socket).map_err(|e| format!("{socket}: {e}"))?;
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(b"\n"))
        .map_err(|e| format!("запрос: {e}"))?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|e| format!("ответ: {e}"))?;
    Ok(line)
}

fn ctl_logs(min_level: u8, limit: usize) -> i32 {
    let req = emit::render_get_logs_request(min_level, limit);
    let socket =
        std::env::var("HIAWAN_CTL_SOCKET").unwrap_or_else(|_| cli::DEFAULT_CTL_SOCKET.to_string());
    match rpc(&req, &socket) {
        Ok(line) => {
            println!("{}", line.trim_end());
            0
        }
        Err(e) => {
            eprintln!("hiawan-ctl: {e}");
            1
        }
    }
}

/// JSON-RPC `apply` к `steerd` — перечитать и применить спеку плагинов.
fn ctl_apply() -> i32 {
    let req = emit::render_apply_request();
    let socket =
        std::env::var("HIAWAN_CTL_SOCKET").unwrap_or_else(|_| cli::DEFAULT_CTL_SOCKET.to_string());
    match rpc(&req, &socket) {
        Ok(line) => {
            println!("{}", line.trim_end());
            // Ненулевой код при явном отказе apply (ok=false) в ответе.
            if line.contains("\"ok\":false") {
                1
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("hiawan-ctl: {e}");
            1
        }
    }
}

/// Диагностика: dry-run применения ruleset через `nft -c -f -`.
/// Позволяет выявить ошибки синтаксиса и `Not supported` от ядра (EOPNOTSUPP)
/// до перезапуска сервиса/загрузки таблицы.
fn check_nft(ruleset: &str) -> i32 {
    let mut child = match Process::new("nft")
        .args(["-c", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            eprintln!("hiawan-ctl: nft: {e}");
            return 1;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(ruleset.as_bytes()) {
            eprintln!("hiawan-ctl: nft stdin: {e}");
            let _ = child.wait();
            return 1;
        }
    }
    match child.wait() {
        Ok(status) => {
            if status.success() {
                eprintln!("hiawan-ctl: nft check OK");
            }
            status.code().unwrap_or(1)
        }
        Err(e) => {
            eprintln!("hiawan-ctl: nft: {e}");
            1
        }
    }
}

fn run_shell(cmd: &str) -> i32 {
    match Process::new("sh").arg("-c").arg(cmd).status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            eprintln!("hiawan-ctl: {e}");
            1
        }
    }
}

fn warp_cmd(
    action: WarpAction,
    profile_path: &str,
    license: Option<&str>,
    obfuscation: bool,
    apply: bool,
) -> i32 {
    match action {
        WarpAction::Status => match warp::load_profile(profile_path) {
            Ok(p) => {
                println!("{}", serde_json::to_string_pretty(&p).unwrap_or_default());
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
            let driver = warp::WarpDriver::select(obfuscation, Path::new(AWG_MODULE).exists());
            let commands = if action == WarpAction::Up {
                let wan_dev = std::env::var("HIAWAN_WAN_DEV").unwrap_or_else(|_| "eth0".into());
                let wan_gw =
                    std::env::var("HIAWAN_WAN_GW").unwrap_or_else(|_| "192.168.1.1".into());
                let mut v = warp::render_interface_commands(&p, driver);
                v.extend(warp::render_anti_loop_rules(&p, &wan_dev, &wan_gw));
                v
            } else {
                cli::render_warp_down_commands()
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
            let req = warp::build_register_request(&public_b64, "y");
            let curl = cli::render_curl_command(req.method, &req.url, &req.headers, &req.body);
            if apply {
                match Process::new("sh").arg("-c").arg(&curl).output() {
                    Ok(out) => {
                        let text = String::from_utf8_lossy(&out.stdout);
                        match warp::parse_register_response(&text) {
                            Ok(mut p) => {
                                p.private_key = private_b64;
                                // WAR+: отдельный PUT /account с тем же токеном (§24).
                                if let Some(lic) = license {
                                    let r = warp::build_license_request(&p, lic, &p.access_token);
                                    let c = cli::render_curl_command(
                                        r.method, &r.url, &r.headers, &r.body,
                                    );
                                    let _ = Process::new("sh").arg("-c").arg(c).status();
                                }
                                match warp::save_profile(profile_path, &p) {
                                    Ok(()) => println!("OK: {profile_path} (0600)"),
                                    Err(e) => {
                                        eprintln!("hiawan-ctl: {e}");
                                        return 1;
                                    }
                                }
                                0
                            }
                            Err(e) => {
                                eprintln!("hiawan-ctl: {e}");
                                1
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("hiawan-ctl: {e}");
                        1
                    }
                }
            } else {
                println!("{curl}");
                0
            }
        }
    }
}

fn emu_cmd(action: EmuAction, profile: Option<&str>, json: bool, passthrough: &[String]) -> i32 {
    match action {
        EmuAction::List => {
            let mut names = Vec::new();
            if let Ok(dir) = fs::read_dir(cli::DEFAULT_EMU_PROFILES_DIR) {
                for entry in dir.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if let Some(id) = cli::profile_id_from_filename(&name) {
                        names.push(id);
                    }
                }
            }
            names.sort();
            println!("{}", cli::render_emu_list(&names, json));
            0
        }
        EmuAction::Trace => {
            let text = fs::read_to_string(cli::UART_LOG).unwrap_or_default();
            println!("{}", cli::render_emu_trace(&text, json));
            0
        }
        EmuAction::Check | EmuAction::Run => {
            if let Some(id) = profile {
                let path = format!("{}/{id}.json", cli::DEFAULT_EMU_PROFILES_DIR);
                if let Ok(text) = fs::read_to_string(&path) {
                    match hiawan_core::emu::parse_profile(&text) {
                        Ok(p) => {
                            eprintln!("hiawan emu: {:?} / {}", p.backend, p.target);
                            if let Some(cmd) = &p.cmd {
                                return run_shell(cmd);
                            }
                        }
                        Err(e) => {
                            eprintln!("hiawan emu: профиль {id}: {e}");
                            return 1;
                        }
                    }
                }
            }
            match Process::new("sh")
                .arg(EMU_CHECK)
                .env("HIAWAN_QEMU_ARGS", passthrough.join(" "))
                .output()
            {
                Ok(out) => {
                    eprint!("{}", String::from_utf8_lossy(&out.stderr));
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    match cli::emu_report_line(&stdout) {
                        Some(line) => {
                            println!("{line}");
                            cli::emu_exit_code(line).unwrap_or(1)
                        }
                        None => {
                            eprintln!("hiawan emu: нет JSON-отчёта (§26)");
                            1
                        }
                    }
                }
                Err(e) => {
                    eprintln!("hiawan emu: {e}");
                    1
                }
            }
        }
    }
}

fn upstream_add(
    uri: &str,
    spec: &str,
    detour: Option<&str>,
    bootstrap: Option<&str>,
    sni: Option<&str>,
    ipv4_only: bool,
    ipv6_only: bool,
) -> i32 {
    let opts = hiawan_ctl::upstream::AddOptions {
        bootstrap: bootstrap.map(|s| s.to_string()),
        sni: sni.map(|s| s.to_string()),
        ipv4_only,
        ipv6_only,
        detour: detour.map(|s| s.to_string()),
    };
    match hiawan_ctl::upstream::add_to_spec(Path::new(spec), uri, &opts) {
        Ok(val) => {
            let changed = val
                .get("changed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            if changed {
                if let Err(e) = sync_dns_uci(Path::new(spec)) {
                    eprintln!("hiawan-ctl: предупреждение: UCI не обновлён: {e}");
                }
                eprintln!("hiawan-ctl: spec обновлён, применяю через steerd apply...");
                let rc = ctl_apply();
                if rc != 0 {
                    return rc;
                }
            }
            0
        }
        Err(e) => {
            eprintln!("hiawan-ctl: {e}");
            1
        }
    }
}

fn upstream_refresh(spec: &str, bootstrap: Option<&str>, ipv4_only: bool, ipv6_only: bool) -> i32 {
    let opts = hiawan_ctl::upstream::RefreshOptions {
        bootstrap: bootstrap.map(|s| s.to_string()),
        ipv4_only,
        ipv6_only,
    };
    match hiawan_ctl::upstream::refresh_spec(Path::new(spec), &opts) {
        Ok(val) => {
            let changed = val
                .get("changed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            if changed {
                if let Err(e) = sync_dns_uci(Path::new(spec)) {
                    eprintln!("hiawan-ctl: предупреждение: UCI не обновлён: {e}");
                }
                eprintln!("hiawan-ctl: spec обновлён, применяю через steerd apply...");
                let rc = ctl_apply();
                if rc != 0 {
                    return rc;
                }
            }
            0
        }
        Err(e) => {
            eprintln!("hiawan-ctl: {e}");
            1
        }
    }
}

fn sync_dns_uci(spec_path: &Path) -> Result<(), String> {
    let root = hiawan_ctl::upstream::spec::load_spec(spec_path)?;
    let servers = hiawan_ctl::upstream::uci::dns_servers_from_spec(&root);
    let script = hiawan_ctl::upstream::uci::render_uci_sync_script(&servers);
    let status = Process::new("sh")
        .arg("-c")
        .arg(&script)
        .status()
        .map_err(|e| format!("не удалось запустить sh/uci: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("uci sync завершился с ошибкой: {status}"))
    }
}
