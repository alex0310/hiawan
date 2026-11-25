//! Системная обвязка `hiawan-ctl`: UDS-запрос к демону, внешний `curl`,
//! запуск `tools/emu-check.sh`. Вынесена из test-сборки через `cfg(not(test))`.

use hiawan_ctl::cli::{self, Command, EmuAction, MasqueAction};
use hiawan_ctl::emit;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command as Process, Stdio};

mod masque_watchdog_sys;
mod secrets;
mod warp_masque_sys;
mod warp_sys;

pub(super) use secrets::{secure_curl_request, SecretHeaders};

const EMU_CHECK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/emu-check.sh");
const EMU_SYSTEM_CHECK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tools/emu-system-check.sh"
);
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
            license_file,
            obfuscation,
            apply,
            once,
            interval_sec,
            endpoint_ip,
        } => warp_sys::warp_cmd(
            action,
            &profile,
            warp_sys::WarpOptions {
                license: license.as_deref(),
                license_file: license_file.as_deref(),
                obfuscation,
                apply,
                once,
                interval_sec,
                endpoint_ip: endpoint_ip.as_deref(),
            },
        ),
        Command::WarpMasque {
            action,
            profile,
            config,
            apply,
            once,
            interval_sec,
            endpoint_ip,
            port,
            timeout_sec,
        } => warp_masque_sys::masque_cmd(
            action,
            warp_masque_sys::MasqueOptions {
                profile: &profile,
                config: &config,
                apply,
                once,
                interval_sec,
                endpoint_ip: endpoint_ip.as_deref(),
                port,
                timeout_sec,
            },
        ),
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

/// Раздел `masque` из spec.json применяется тем же `apply`/SIGHUP. Плохая
/// спека或缺ный раздел — не причина откатывать уже применённые плагины.
fn apply_masque_from_spec() -> i32 {
    let path =
        std::env::var("HIAWAN_SPEC_PATH").unwrap_or_else(|_| cli::DEFAULT_SPEC_PATH.to_string());
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let Some(spec) = hiawan_ctl::masque_spec::parse_masque_spec(&text) else {
        return 0;
    };
    if !spec.enabled {
        return 0;
    }
    let profile = cli::DEFAULT_WARP_PROFILE.to_string();
    warp_masque_sys::masque_cmd(
        MasqueAction::Up,
        warp_masque_sys::MasqueOptions {
            profile: &profile,
            config: &spec.config,
            apply: true,
            once: false,
            interval_sec: 30,
            endpoint_ip: None,
            port: None,
            timeout_sec: 10,
        },
    )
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
                apply_masque_from_spec()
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
                            if p.backend == hiawan_core::emu::EmuBackend::QemuSystem {
                                let mut cmd = Process::new("sh");
                                let proc = cmd.arg(EMU_SYSTEM_CHECK);
                                if let Some(k) = &p.kernel {
                                    proc.env("HIAWAN_EMU_KERNEL", k);
                                }
                                if let Some(r) = &p.rootfs {
                                    proc.env("HIAWAN_EMU_ROOTFS", r);
                                }
                                return emu_report_command(proc);
                            }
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
            let mut cmd = Process::new("sh");
            emu_report_command(
                cmd.arg(EMU_CHECK)
                    .env("HIAWAN_QEMU_ARGS", passthrough.join(" ")),
            )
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

/// Общий разбор JSON-отчёта эмуляторных гейтов (user-mode и system-mode).
fn emu_report_command(proc: &mut Process) -> i32 {
    match proc.output() {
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
