//! Системная обвязка MASQUE: enroll через `curl`, запуск демона через
//! `/etc/init.d/hiawan-masque`, ip/nft/fw4-команды из чистой логики.
//! Секреты (токен, P-256 ключ) не печатаются и не пишутся в логи.

use super::run_shell;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hiawan_ctl::cli::{self, MasqueAction};
use hiawan_ctl::warp::{self, masque, masque_route};
use hiawan_masque::cert as mcert;
use std::process::Command as Process;

const MASQUE_INIT: &str = "/etc/init.d/hiawan-masque";
const MASQUE_BIN: &str = "/usr/sbin/hiawan-masque";
const ENROLL_BYPASS_COMMENT: &str = "hiawan-masque-enroll-bypass";
/// Резервные anycast-адреса Cloudflare, если `nslookup` недоступен.
const ENROLL_FALLBACK_IPS: &[&str] = &[
    "172.66.3.170",
    "162.159.143.174",
    "162.159.192.1",
    "162.159.193.1",
    "188.114.96.1",
];

pub(super) struct MasqueOptions<'a> {
    pub profile: &'a str,
    pub config: &'a str,
    pub apply: bool,
    pub endpoint_ip: Option<&'a str>,
    pub port: Option<u16>,
    pub timeout_sec: u64,
}

pub(super) fn masque_cmd(action: MasqueAction, opts: MasqueOptions<'_>) -> i32 {
    match action {
        MasqueAction::Register => register(&opts),
        MasqueAction::Up => up(&opts),
        MasqueAction::Down => down(&opts),
        MasqueAction::Probe => probe(&opts),
        MasqueAction::Status => status(&opts),
    }
}

fn fail(msg: &str) -> i32 {
    eprintln!("hiawan-ctl: {msg}");
    1
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn masque_bin() -> String {
    std::env::var("HIAWAN_MASQUE_BIN").unwrap_or_else(|_| MASQUE_BIN.to_string())
}

/// IP для временного bypass во время enroll: резолвим API-хост, добавляем
/// явный `--endpoint-ip`, иначе берём известные anycast-адреса.
fn enroll_bypass_ips(extra: Option<&str>) -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(out) = Process::new("sh")
        .arg("-c")
        .arg("nslookup cloudflareclient.com 2>/dev/null | awk '/Address 1:/{print $3; exit}'")
        .output()
    {
        if let Ok(s) = String::from_utf8(out.stdout) {
            let ip = s.trim().to_string();
            if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                ips.push(ip);
            }
        }
    }
    if let Some(ip) = extra {
        if ip.parse::<std::net::Ipv4Addr>().is_ok() {
            ips.push(ip.to_string());
        }
    }
    if ips.is_empty() {
        ips.extend(ENROLL_FALLBACK_IPS.iter().map(|s| (*s).to_string()));
    }
    ips
}

fn add_enroll_bypass(ips: &[String]) {
    for ip in ips {
        let _ = run_shell(&format!(
            "nft insert rule inet hiawan output 'ip daddr {ip} ct mark set (ct mark & 0x0000ffff) | {:#010x} comment \"{}\"' 2>/dev/null || true",
            hiawan_core::mark::HIAWAN_BYPASS_BIT,
            ENROLL_BYPASS_COMMENT
        ));
    }
}

fn del_enroll_bypass() {
    let _ = run_shell(&format!(
        "nft -a list chain inet hiawan output 2>/dev/null | awk '/comment \"{}\"/{{for(i=1;i<=NF;i++) if($i==\"handle\") print $(i+1)}}' | while read -r h; do nft delete rule inet hiawan output handle $h; done",
        ENROLL_BYPASS_COMMENT
    ));
}

/// Dry-run команды не должен раскрывать токен из WARP-профиля.
fn redact_curl(mut cmd: String) -> String {
    const PREFIX: &str = "Bearer ";
    if let Some(pos) = cmd.find(PREFIX) {
        let rest = &cmd[pos + PREFIX.len()..];
        let end = rest.find(' ').unwrap_or(rest.len());
        cmd.replace_range(pos + PREFIX.len()..pos + PREFIX.len() + end, "<redacted>");
    }
    cmd
}

fn register(opts: &MasqueOptions<'_>) -> i32 {
    let device = match warp::load_profile(opts.profile) {
        Ok(p) => p,
        Err(e) => return fail(&e.to_string()),
    };
    let (private_b64, public, _) = match masque::generate_p256_keypair() {
        Ok(k) => k,
        Err(e) => return fail(&e.to_string()),
    };
    let spki_b64 = match mcert::p256_spki(&public) {
        Some(v) => STANDARD.encode(v),
        None => return fail("SPKI клиента не собран"),
    };
    let req = masque::build_masque_enroll_request(&device, &spki_b64);
    let curl = cli::render_curl_command_with_endpoint(
        req.method,
        &req.url,
        &req.headers,
        &req.body,
        opts.endpoint_ip,
    );
    if !opts.apply {
        println!("# PATCH MASQUE enrollment (Authorization redacted)");
        println!("{}", redact_curl(curl));
        // Приватный ключ не печатаем даже в dry-run: он уже сгенерирован,
        // но сохраняется только при --apply.
        return 0;
    }

    let ips = enroll_bypass_ips(opts.endpoint_ip);
    add_enroll_bypass(&ips);
    let result = Process::new("sh").arg("-c").arg(&curl).output();
    del_enroll_bypass();
    let out = match result {
        Ok(out) => out,
        Err(e) => return fail(&format!("curl enroll: {e}")),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let (body, status) = cli::parse_curl_http_output(&stdout);
    if !out.status.success() || !status.is_some_and(|s| (200..300).contains(&s)) {
        return fail(&format!(
            "MASQUE enroll: status={status:?} curl_ok={} stderr={stderr}",
            out.status.success()
        ));
    }
    let profile = match masque::parse_masque_enroll_response(body, &private_b64, &device) {
        Ok(p) => p,
        Err(e) => return fail(&format!("MASQUE enroll: {e}")),
    };
    let cfg = masque_route::build_daemon_config(&profile, opts.port.unwrap_or(443));
    let cfg_path = masque_route::daemon_config_path(opts.config);
    if let Err(e) = masque::save_masque_profile(opts.config, &profile) {
        return fail(&e.to_string());
    }
    if let Err(e) = masque_route::save_daemon_config(&cfg_path, &cfg) {
        return fail(&e.to_string());
    }
    println!(
        "OK: MASQUE enroll {} / {} (0600), endpoint {}:{}",
        opts.config, cfg_path, cfg.host, cfg.port
    );
    0
}

fn load_cfg(opts: &MasqueOptions<'_>) -> Result<hiawan_masque::config::MasqueConfig, String> {
    let path = masque_route::daemon_config_path(opts.config);
    let mut cfg = masque_route::load_daemon_config(&path).map_err(|e| {
        format!("нет конфига демона {path} (выполните `warp masque register`): {e}")
    })?;
    if let Some(port) = opts.port {
        cfg.port = port;
    }
    Ok(cfg)
}

fn wan_dev() -> String {
    std::env::var("HIAWAN_WAN_DEV").unwrap_or_else(|_| "wan".to_string())
}

fn wan_gw() -> String {
    std::env::var("HIAWAN_WAN_GW").unwrap_or_else(|_| "192.168.1.1".to_string())
}

fn wait_for_device(dev: &str) -> bool {
    for _ in 0..40 {
        if Process::new("sh")
            .arg("-c")
            .arg(format!(
                "ip link show dev {} >/dev/null 2>&1",
                sh_quote(dev)
            ))
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    false
}

fn up(opts: &MasqueOptions<'_>) -> i32 {
    let cfg = match load_cfg(opts) {
        Ok(cfg) => cfg,
        Err(e) => return fail(&e),
    };
    let cfg_path = masque_route::daemon_config_path(opts.config);
    let commands = masque_route::render_up_commands(&cfg, &wan_dev(), &wan_gw());
    if !opts.apply {
        println!("# {MASQUE_INIT} start; ждём {}", cfg.dev);
        if opts.port.is_some() {
            println!("# --apply пересохранит {cfg_path} с портом {}", cfg.port);
        }
        for cmd in commands {
            println!("{cmd}");
        }
        return 0;
    }
    // Порт из CLI должен уйти и в демона: пересохраняем конфиг (0600).
    if let Err(e) = masque_route::save_daemon_config(&cfg_path, &cfg) {
        return fail(&e.to_string());
    }
    if !std::path::Path::new(MASQUE_INIT).exists() {
        return fail(&format!(
            "нет {MASQUE_INIT}: установите пакет hiawan-masque"
        ));
    }
    let rc = run_shell(&format!("{MASQUE_INIT} start"));
    if rc != 0 {
        return fail("не удалось запустить демон MASQUE");
    }
    if !wait_for_device(&cfg.dev) {
        let _ = run_shell(&format!("{MASQUE_INIT} stop"));
        return fail(&format!("TUN {} не появился", cfg.dev));
    }
    for cmd in commands {
        let rc = run_shell(&cmd);
        if rc != 0 {
            let _ = run_shell(&format!("{MASQUE_INIT} stop"));
            return fail(&format!("команда `{cmd}` завершилась rc={rc}"));
        }
    }
    println!("OK: MASQUE туннель {} поднят ({})", cfg.dev, cfg.host);
    0
}

fn down(opts: &MasqueOptions<'_>) -> i32 {
    let cfg = load_cfg(opts).unwrap_or_else(|_| hiawan_masque::config::MasqueConfig {
        host: "127.0.0.1".into(),
        ..hiawan_masque::config::MasqueConfig::default()
    });
    let commands = masque_route::render_down_commands(&cfg);
    if !opts.apply {
        println!("# {MASQUE_INIT} stop");
        for cmd in commands {
            println!("{cmd}");
        }
        return 0;
    }
    if std::path::Path::new(MASQUE_INIT).exists() {
        let _ = run_shell(&format!("{MASQUE_INIT} stop"));
    }
    for cmd in commands {
        let rc = run_shell(&cmd);
        if rc != 0 {
            eprintln!("hiawan-ctl: MASQUE down: rc={rc} в `{cmd}`");
        }
    }
    println!("OK: MASQUE туннель остановлен");
    0
}

fn probe(opts: &MasqueOptions<'_>) -> i32 {
    let cfg = match load_cfg(opts) {
        Ok(cfg) => cfg,
        Err(e) => return fail(&e),
    };
    let mut cfg_path = masque_route::daemon_config_path(opts.config);
    if !opts.apply {
        // Dry-run ничего не пишет: показываем команду и номер порта отдельно.
        let cmd = format!(
            "{} probe --config {} --timeout {}",
            sh_quote(&masque_bin()),
            sh_quote(&cfg_path),
            opts.timeout_sec
        );
        println!("{cmd}");
        if let Some(port) = opts.port {
            println!("# --apply: probe на порту {port}");
        }
        return 0;
    }
    let temp_cfg = opts.port.is_some();
    if temp_cfg {
        cfg_path = "/run/hiawan/masque-probe.json".to_string();
        let _ = run_shell("mkdir -p /run/hiawan && chmod 0700 /run/hiawan");
        if let Err(e) = masque_route::save_daemon_config(&cfg_path, &cfg) {
            return fail(&e.to_string());
        }
    }
    let cmd = format!(
        "{} probe --config {} --timeout {}",
        sh_quote(&masque_bin()),
        sh_quote(&cfg_path),
        opts.timeout_sec
    );
    let rc = match Process::new("sh").arg("-c").arg(&cmd).output() {
        Ok(out) => {
            print!("{}", String::from_utf8_lossy(&out.stdout));
            eprint!("{}", String::from_utf8_lossy(&out.stderr));
            out.status.code().unwrap_or(1)
        }
        Err(e) => fail(&format!("запуск пробы: {e}")),
    };
    // Временный конфиг содержит ключ — не оставляем его после пробы.
    if temp_cfg {
        let _ = std::fs::remove_file(&cfg_path);
    }
    rc
}

fn status(opts: &MasqueOptions<'_>) -> i32 {
    let p = match masque::load_masque_profile(opts.config) {
        Ok(p) => p,
        Err(e) => return fail(&e.to_string()),
    };
    let mut v = masque_route::profile_public_json(&p);
    let cfg_path = masque_route::daemon_config_path(opts.config);
    if let Ok(cfg) = masque_route::load_daemon_config(&cfg_path) {
        v["endpoint"] = serde_json::json!({
            "host": cfg.host,
            "port": cfg.port,
            "dev": cfg.dev,
            "fwmark": cfg.fwmark,
        });
    }
    println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    0
}
