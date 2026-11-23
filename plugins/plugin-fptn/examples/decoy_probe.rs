//! Diagnostic: race a full reality-mode login across token servers.
//! Usage: cargo run -p hiawan-plugin-fptn --example decoy_probe -- <token>
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn main() {
    run(&std::env::args().collect::<Vec<_>>());
}

fn run(args: &[String]) {
    let token = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| std::env::var("FPTN_TOKEN").unwrap_or_default());
    if token.is_empty() {
        eprintln!("usage: decoy_probe <token>");
        return;
    }
    let cfg = match hiawan_plugin_fptn::config::ClientConfig::parse_token(&token) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("token error: {e}");
            return;
        }
    };
    println!(
        "service={:?} servers={}",
        cfg.service_name,
        cfg.servers.len()
    );
    let sni = "google.com";
    let fwmark = args
        .get(2)
        .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    eprintln!("fwmark=0x{fwmark:08x}");
    let (tx, rx) = mpsc::channel();
    for srv in cfg.servers.iter().take(8) {
        let tx = tx.clone();
        let host = srv.host.clone();
        let port = srv.port;
        let name = srv.name.clone();
        let user = cfg.username.clone();
        let pass = cfg.password.clone();
        let sni = sni.to_string();
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let r = hiawan_plugin_fptn::api::login_with_mark(
                    &host,
                    port,
                    &sni,
                    &user,
                    &pass,
                    true,
                    Duration::from_secs(8),
                    fwmark,
                );
                let _ = tx.send((name, host, r.map_err(|e| e.to_string())));
            })
            .unwrap();
    }
    drop(tx);
    println!("spawned 8 workers");
    let deadline = Instant::now() + Duration::from_secs(25);
    let mut last = String::new();
    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(rem) {
            Ok((name, host, Ok(_))) => {
                println!("LOGIN_OK name={name} host={host}");
                return;
            }
            Ok((name, host, Err(e))) => {
                println!("LOGIN_FAIL name={name} host={host} err={e}");
                last = e;
            }
            Err(_) => break,
        }
    }
    println!("ALL_FAILED last={last}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(host: &str, port: u16) -> String {
        let json = format!(
            r#"{{"version":1,"service_name":"probe","username":"u","password":"p","servers":[{{"name":"local","host":"{host}","port":{port},"md5_fingerprint":""}}]}}"#
        );
        format!(
            "fptn://{}",
            hiawan_plugin_fptn::util::base64_encode(json.as_bytes())
        )
    }

    #[test]
    fn entry_point_without_token_returns() {
        std::env::remove_var("FPTN_TOKEN");
        main();
        run(&[]);
    }

    #[test]
    fn workers_report_failed_login_without_network() {
        let args = vec![
            "decoy_probe".to_string(),
            token("127.0.0.1", 1),
            "0x2".to_string(),
        ];
        run(&args);
        // An invalid token takes the error branch without spawning threads.
        run(&["decoy_probe".into(), "bad-token".into()]);
    }
}
