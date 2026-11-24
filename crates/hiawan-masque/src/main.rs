//! `hiawan-masque` — демон MASQUE (CONNECT-IP поверх HTTP/3) к Cloudflare WARP.
//!
//! Чистая логика протокола — в библиотеке (`hiawan_masque`) с unit-тестами;
//! сетевая обвязка (QUIC/TUN/TLS) живёт только в этой системной части под
//! `#[cfg(not(test))]` — как `glue` у hiawan-ctl. Она проверяется живым
//! `self-test` на loopback и E2E на устройстве, а не instrumented unit-coverage.

#[cfg(not(test))]
#[path = "binmod/echo.rs"]
mod echo;
#[cfg(not(test))]
#[path = "binmod/tun.rs"]
mod tun;
#[cfg(not(test))]
#[path = "binmod/tunnel.rs"]
mod tunnel;
#[cfg(not(test))]
#[path = "binmod/verify.rs"]
mod verify;

#[cfg(not(test))]
fn main() {
    std::process::exit(run());
}

#[cfg(test)]
fn main() {}

#[cfg(not(test))]
fn run() -> i32 {
    use hiawan_masque::cli::{self, Action};
    use hiawan_masque::frame::parse_datagram;
    use hiawan_masque::probe_pkt::{probe_datagram, probe_reply_is_ours};
    use std::net::{SocketAddr, UdpSocket};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    let args: Vec<String> = std::env::args().skip(1).collect();
    match cli::parse_args(&args) {
        Action::Help => {
            print_usage();
            0
        }
        Action::Invalid(why) => {
            eprintln!("hiawan-masque: {why}");
            print_usage();
            2
        }
        Action::SelfTest => {
            let rt = match runtime() {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("hiawan-masque: {e}");
                    return 2;
                }
            };
            rt.block_on(async {
                // Свободный порт: bind(0) → порт → отпускаем.
                let s = UdpSocket::bind("127.0.0.1:0").unwrap();
                let port = s.local_addr().unwrap().port();
                drop(s);
                let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
                let (cfg, der, pkcs8) = echo::material(port);
                let server = match tunnel::test_server_config(der, pkcs8) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("hiawan-masque: {e}");
                        return 1;
                    }
                };
                let (tx, rx) = tokio::sync::oneshot::channel();
                tokio::spawn(echo::serve(server, addr, tx));
                if rx.await.is_err() {
                    return 1;
                }
                let client = match tunnel::build_client_config(&cfg) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("hiawan-masque: {e}");
                        return 1;
                    }
                };
                let ep = match tunnel::make_endpoint(&cfg, client) {
                    Ok(ep) => ep,
                    Err(e) => {
                        eprintln!("hiawan-masque: {e}");
                        return 1;
                    }
                };
                let session = match tokio::time::timeout(
                    Duration::from_secs(5),
                    tunnel::open_session(&cfg, &ep),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        eprintln!("hiawan-masque: {e}");
                        return 1;
                    }
                    Err(_) => {
                        eprintln!("hiawan-masque: тайм-аут рукопожатия");
                        return 1;
                    }
                };
                let id: u16 = 0x5a5a;
                let dg = probe_datagram(session.qsid, "172.16.0.2", id).unwrap();
                if session.conn.send_datagram(bytes::Bytes::from(dg)).is_err() {
                    return 1;
                }
                match tokio::time::timeout(Duration::from_secs(3), session.conn.read_datagram())
                    .await
                {
                    Ok(Ok(d)) => {
                        let ok = parse_datagram(&d, session.qsid)
                            .map(|(_, _, pkt)| probe_reply_is_ours(pkt, id))
                            .unwrap_or(false);
                        println!(
                            "{{\"self_test\":true,\"probe_ok\":{ok},\"qsid\":{}}}",
                            session.qsid
                        );
                        if ok {
                            0
                        } else {
                            1
                        }
                    }
                    _ => {
                        println!("{{\"self_test\":true,\"probe_ok\":false}}");
                        1
                    }
                }
            })
        }
        Action::Probe {
            config,
            timeout_sec,
            fwmark,
        } => match cli::load_config(&config) {
            Ok(cfg) => match runtime() {
                Ok(rt) => rt.block_on(async move {
                    let cfg = with_fwmark(cfg, fwmark);
                    match tunnel::probe(&cfg, timeout_sec).await {
                        Ok(rtt) => {
                            println!("{{\"probe_ok\":true,\"rtt_ms\":{rtt}}}");
                            0
                        }
                        Err(e) => {
                            eprintln!("hiawan-masque: probe: {e}");
                            1
                        }
                    }
                }),
                Err(e) => {
                    eprintln!("hiawan-masque: {e}");
                    2
                }
            },
            Err(e) => {
                eprintln!("hiawan-masque: {e}");
                2
            }
        },
        Action::Run { config, fwmark } => match cli::load_config(&config) {
            Ok(cfg) => match runtime() {
                Ok(rt) => rt.block_on(async move {
                    let cfg = with_fwmark(cfg, fwmark);
                    let stop = Arc::new(AtomicBool::new(false));
                    let watcher = stop.clone();
                    tokio::spawn(async move {
                        if tokio::signal::ctrl_c().await.is_ok() {
                            watcher.store(true, Ordering::Relaxed);
                        }
                    });
                    match tunnel::run_tunnel(&cfg, &stop).await {
                        Ok(()) => 0,
                        Err(e) => {
                            eprintln!("hiawan-masque: {e}");
                            1
                        }
                    }
                }),
                Err(e) => {
                    eprintln!("hiawan-masque: {e}");
                    2
                }
            },
            Err(e) => {
                eprintln!("hiawan-masque: {e}");
                2
            }
        },
    }
}

#[cfg(not(test))]
fn with_fwmark(
    mut cfg: hiawan_masque::config::MasqueConfig,
    fwmark: Option<u32>,
) -> hiawan_masque::config::MasqueConfig {
    if let Some(mark) = fwmark {
        cfg.fwmark = mark;
    }
    cfg
}

#[cfg(not(test))]
fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))
}

#[cfg(not(test))]
fn print_usage() {
    println!(
        "hiawan-masque <probe|run|self-test> --config <masque.json> [--timeout SEC]\n  probe:     QUIC + CONNECT-IP + ICMP-эхо без TUN\n  run:       туннель с TUN-устройством\n  --fwmark N переопределяет SO_MARK (0 — без CAP_NET_ADMIN)\n  self-test: полный стек на loopback без Cloudflare"
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn entry_point_under_test_harness() {
        super::main();
    }
}
