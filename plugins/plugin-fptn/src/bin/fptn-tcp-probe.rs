//! `fptn-tcp-probe`: health/latency TCP-проба сервера FPTN (§10.1 ТЗ).
//! Вся логика — в `hiawan_plugin_fptn::probe`, здесь только argv/exit.

#[cfg(not(test))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let host = args.first().cloned().unwrap_or_else(|| "127.0.0.1".into());
    let port = args
        .get(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(443);
    let timeout = args
        .get(2)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(hiawan_plugin_fptn::probe::DEFAULT_PROBE_TIMEOUT_MS);
    let target = match hiawan_plugin_fptn::probe::parse_target(&host, port, Some(timeout)) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("fptn-tcp-probe: {e}");
            std::process::exit(2);
        }
    };
    match hiawan_plugin_fptn::probe::probe_tcp(&target) {
        Ok(rtt_ms) => {
            println!("{{\"ok\":true,\"rtt_ms\":{rtt_ms}}}");
            std::process::exit(0);
        }
        Err(e) => {
            println!(
                "{{\"ok\":false,\"error\":{}}}",
                hiawan_plugin_fptn::probe::json_error(&e)
            );
            std::process::exit(1);
        }
    }
}
