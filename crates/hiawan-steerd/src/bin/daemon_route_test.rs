//! Реальный сетевой тест для LuCI: DNS → маршрут → ping → HTTP.
//! Вся логика разбора/рендеринга — в `hiawan_steerd::route_test`.

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use hiawan_steerd::route_test::{self, RouteProbe};
use std::net::IpAddr;
use std::process::{Command, Stdio};

fn run(program: &str, args: &[&str]) -> String {
    match Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    {
        Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
        Err(_) => String::new(),
    }
}

fn output_name(route_id: u8) -> &'static str {
    match route_id {
        0 => "direct",
        1 => "masque",
        2 => "fptn",
        _ => "plugin",
    }
}

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>) -> String {
    let ExtendedRequest::RouteTest { query } = req else {
        return control_ext::render_operation_response(false, "unsupported route.test request");
    };
    let route_id = ctx.engine.route_hint(&query).route_id;
    let mut p = RouteProbe {
        query: query.clone(),
        address: String::new(),
        route: String::new(),
        device: String::new(),
        table: None,
        route_id,
        output: output_name(route_id).to_string(),
        ping_received: None,
        ping_rtt_ms: None,
        http_code: None,
        http_ms: None,
        error: String::new(),
    };
    let address = match query.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => {
            let dns = run("nslookup", &[&query, "127.0.0.1"]);
            let resolved = route_test::first_ip(&dns)
                .or_else(|| route_test::first_ip(&run("getent", &["ahostsv4", &query])));
            match resolved {
                Some(ip) => ip,
                None => {
                    p.error = "DNS: адрес не получен".to_string();
                    return format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}}", p.render());
                }
            }
        }
    };
    p.address = address.clone();

    let mut route_args: Vec<String> = vec!["route".into(), "get".into(), address.clone()];
    if route_id != 0 {
        route_args.push(format!(
            "mark 0x{:08x}",
            hiawan_core::mark::fwmark_for_route(route_id)
        ));
    }
    // `mark 0x...` должен быть одним аргументом.
    let last = route_args.pop().unwrap_or_default();
    for part in last.split_whitespace() {
        route_args.push(part.to_string());
    }
    let refs: Vec<&str> = route_args.iter().map(String::as_str).collect();
    p.route = run("ip", &refs).trim().to_string();
    if let Some((dev, table)) = route_test::route_info(&p.route) {
        p.device = dev;
        p.table = table;
    }

    // Проба должна идти тем же путём, что и трафик LAN-клиента: локальные
    // сокеты демона попадают в output-цепь с bypass и ушли бы в WAN.
    let via_tunnel = p.device.starts_with("tun-")
        || p.device.starts_with("hiawan-masque")
        || p.device == "hiawan_warp0"
        || p.device == "wg_warp";
    let mut ping_args: Vec<&str> = vec!["-c", "3", "-W", "2"];
    if via_tunnel {
        ping_args.push("-I");
        ping_args.push(&p.device);
    }
    ping_args.push(&address);
    if let Some((received, rtt)) = route_test::ping_stats(&run("ping", &ping_args)) {
        p.ping_received = Some(received);
        p.ping_rtt_ms = rtt;
    }

    let resolve = format!("{query}:443:{address}");
    let url = format!("https://{query}/");
    let mut curl_args: Vec<&str> = vec![
        "-k",
        "-sS",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code} %{time_total}",
        "--max-time",
        "6",
        "--noproxy",
        "*",
    ];
    if via_tunnel {
        curl_args.push("--interface");
        curl_args.push(&p.device);
    }
    curl_args.push("--resolve");
    curl_args.push(&resolve);
    curl_args.push(&url);
    let probe = run("curl", &curl_args);
    let mut parts = probe.split_whitespace();
    p.http_code = parts.next().and_then(|s| s.parse::<u16>().ok());
    p.http_ms = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .map(|s| (s * 1000.0).round() as u32);
    if p.http_code.is_none() {
        p.error = "HTTP: ответ не получен".to_string();
    }
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}}", p.render())
}
