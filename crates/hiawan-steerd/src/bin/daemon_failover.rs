//! Фоновая проверка туннелей на HTTP-уровне: если сайт из списка отвечает
//! отказом через туннель, но работает напрямую — его IP временно идёт в WAN.
//! curl сам резолвит домен и отдаёт `remote_ip`, поэтому блокирующих DNS-запросов
//! демона нет, а исключение создаётся для реально использованного адреса.

use hiawan_steerd::{nftsets, tunnel_failover};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const CURL_TIMEOUT: &str = "4";

struct Probe {
    code: Option<u16>,
    ip: Option<String>,
}

fn curl_probe(domain: &str, iface: Option<&str>) -> Probe {
    let mut args = vec![
        "-k".to_string(),
        "-sS".into(),
        "-o".into(),
        "/dev/null".into(),
        "-w".into(),
        "%{http_code} %{remote_ip}".into(),
        "--max-time".into(),
        CURL_TIMEOUT.into(),
        "--noproxy".into(),
        "*".into(),
    ];
    if let Some(iface) = iface {
        args.push("--interface".into());
        args.push(iface.to_string());
    }
    args.push(format!("https://{domain}/"));
    let out = Command::new("curl").args(&args).output();
    match out {
        Ok(o) => {
            let (code, ip) = tunnel_failover::http_probe(&String::from_utf8_lossy(&o.stdout));
            Probe { code, ip }
        }
        Err(e) => {
            eprintln!("hiawan failover: curl {domain}: {e}");
            Probe {
                code: None,
                ip: None,
            }
        }
    }
}

fn nft(args: Vec<String>) -> bool {
    match Command::new("nft").args(&args).output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            eprintln!(
                "hiawan failover: nft {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&o.stderr).trim()
            );
            false
        }
        Err(e) => {
            eprintln!("hiawan failover: nft: {e}");
            false
        }
    }
}

fn acceptable(code: Option<u16>) -> bool {
    code.is_some_and(|c| (200..400).contains(&c))
}

fn check(spec_path: &str) {
    let spec = match fs::read_to_string(spec_path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let mut checked = 0usize;
    'lists: for (list, route_id) in tunnel_failover::tunnel_lists(&spec) {
        let Some(file) = tunnel_failover::list_file(&spec, &list) else {
            continue;
        };
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        for domain in text
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            if checked >= 24 {
                break 'lists;
            }
            checked += 1;
            let iface = if route_id == 2 {
                "tun-fptn0"
            } else if Path::new("/sys/class/net/wg_warp").exists()
                && !Path::new("/sys/class/net/hiawan-masque0").exists()
            {
                "wg_warp"
            } else {
                "hiawan-masque0"
            };
            let tunnel = curl_probe(domain, Some(iface));
            if acceptable(tunnel.code) {
                continue;
            }
            let Some(ip) = tunnel.ip else { continue };
            let v6 = ip.contains(':');
            let Some(add) = nftsets::direct_element_args(v6, &ip) else {
                continue;
            };
            if !nft(add) {
                continue;
            }
            let direct = curl_probe(domain, None);
            if acceptable(direct.code) {
                eprintln!(
                    "hiawan failover: {domain} ({ip}) туннель {:?}, direct {:?} — оставлен в direct",
                    tunnel.code, direct.code
                );
            } else {
                if let Some(del) = nftsets::delete_direct_element_args(v6, &ip) {
                    nft(del);
                }
                eprintln!("hiawan failover: {domain} ({ip}) недоступен оба пути, исключение снято");
            }
        }
    }
    eprintln!("hiawan failover: проверено доменов {checked}");
}

/// Фоновый цикл: первая проверка через минуту, дальше раз в 5 минут.
pub(super) fn watch(spec_path: String) {
    std::thread::sleep(Duration::from_secs(60));
    loop {
        check(&spec_path);
        std::thread::sleep(Duration::from_secs(300));
    }
}
