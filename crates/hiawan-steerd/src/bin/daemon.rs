//! Системная обвязка демона (§25/§26): epoll + timerfd + signalfd,
//! Generic Netlink к `kmod-hiawan`, UDS DNS/control, TCP метрики.
//! Ни одного бизнес-решения: все события идут в `hiawan_core::engine`,
//! ответы — из `control`/`metrics`, логи — в `LogRing`.

use hiawan_core::engine::{EngineAction, EngineEvent, FiveTuple, SteerEngine, TimerId};
use hiawan_core::logbuf::{LogLevel, LogRing};
use hiawan_core::mark;
use hiawan_core::metrics;
use hiawan_steerd::config::{parse_config, DaemonConfig};
use hiawan_steerd::control::{self, ControlRequest};
use hiawan_steerd::dns_ipc::DnsListener;
use hiawan_steerd::genl::{GenlClient, PacketEvent, VerdictMsg};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::mem::MaybeUninit;
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::Duration;

const DEFAULT_CONFIG: &str = "/etc/config/hiawan";
const MAX_EVENTS: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const PURGE_INTERVAL_MS: u64 = 60_000;

fn now_ms() -> u64 {
    let mut ts = MaybeUninit::<libc::timespec>::uninit();
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, ts.as_mut_ptr()) } != 0 {
        return 0;
    }
    let t = unsafe { ts.assume_init() };
    (t.tv_sec as u64).saturating_mul(1000) + (t.tv_nsec / 1_000_000) as u64
}

fn log(ring: &mut LogRing, level: LogLevel, msg: &str) {
    let _ = ring.push(level, now_ms(), msg.as_bytes());
}

fn epoll_create() -> Result<i32, String> {
    let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if fd < 0 {
        Err(format!(
            "epoll_create1: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(fd)
    }
}

fn epoll_add(epfd: i32, fd: i32) -> Result<(), String> {
    let mut ev: libc::epoll_event = unsafe { std::mem::zeroed() };
    ev.events = libc::EPOLLIN as u32;
    ev.u64 = fd as u64;
    if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) } != 0 {
        return Err(format!(
            "epoll_ctl(ADD {fd}): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn setup_timer() -> Result<i32, String> {
    let fd = unsafe {
        libc::timerfd_create(
            libc::CLOCK_MONOTONIC,
            libc::TFD_CLOEXEC | libc::TFD_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(format!(
            "timerfd_create: {}",
            std::io::Error::last_os_error()
        ));
    }
    arm_timer(fd, PURGE_INTERVAL_MS);
    Ok(fd)
}

fn arm_timer(fd: i32, interval_ms: u64) {
    let zero = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let spec = libc::itimerspec {
        it_interval: zero,
        it_value: libc::timespec {
            tv_sec: (interval_ms / 1000) as i64,
            tv_nsec: ((interval_ms % 1000) * 1_000_000) as i64,
        },
    };
    unsafe {
        libc::timerfd_settime(fd, 0, &spec, std::ptr::null_mut());
    }
}

fn setup_signals() -> Result<i32, String> {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err("pthread_sigmask(SIG_BLOCK)".into());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd < 0 {
            return Err(format!("signalfd: {}", std::io::Error::last_os_error()));
        }
        Ok(fd)
    }
}

fn setup_ctl(path: &str) -> Result<UnixListener, String> {
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let _ = fs::remove_file(path); // stale socket после перезапуска
    let listener = UnixListener::bind(path).map_err(|e| format!("bind {path}: {e}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .map_err(|e| format!("chmod 0660 {path}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking ctl: {e}"))?;
    Ok(listener)
}

fn setup_metrics(cfg: &DaemonConfig) -> Result<TcpListener, String> {
    let port = cfg
        .metrics_listen
        .rsplit(':')
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(metrics::METRICS_PORT);
    // METRICS_ADDR уже включает порт; ТЗ требует только loopback, поэтому
    // адрес собираем заново из хоста и порта из конфига.
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).map_err(|e| format!("bind {addr}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking metrics: {e}"))?;
    Ok(listener)
}

fn feed_packet(
    engine: &mut SteerEngine,
    genl: &mut GenlClient,
    event: &PacketEvent,
    ring: &mut LogRing,
) {
    // UAPI пока несёт ct_id/порядковый номер/payload; полный 5-tuple появится
    // вместе с расширением атрибутов. DNS-корреляция по IP работает через
    // DnsResolved, а DPI-тег — по payload.
    let tuple = FiveTuple {
        src_ip: [0; 16],
        dst_ip: [0; 16],
        src_port: 0,
        dst_port: 0,
        l4_proto: 6,
        l3_family: 2,
    };
    let actions = engine.handle(EngineEvent::PacketCaptured {
        ct_id: event.ct_id,
        tuple,
        packet_num: event.packet_num,
        payload: &event.payload,
        current_ctmark: 0,
        now_ms: now_ms(),
    });
    for action in actions {
        if let EngineAction::SetCtVerdict {
            ct_id, new_ctmark, ..
        } = action
        {
            let verdict = VerdictMsg {
                ct_id,
                route_id: mark::route_id(new_ctmark),
                dpi_tag: mark::tag(new_ctmark),
                bypass: mark::is_bypass(new_ctmark),
                drop: mark::is_drop(new_ctmark),
            };
            if let Err(e) = genl.set_verdict(&verdict) {
                log(ring, LogLevel::Warn, &format!("set_verdict: {e}"));
            }
        }
    }
}

fn handle_ctl(
    listener: &UnixListener,
    engine: &SteerEngine,
    ring: &LogRing,
    genl_ready: bool,
    metrics_listen: &str,
) {
    while let Ok((mut stream, _)) = listener.accept() {
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let mut line = String::new();
        {
            let mut reader = BufReader::new(&mut stream);
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
        }
        let response = match control::parse_request(line.trim_end()) {
            Ok(ControlRequest::GetLogs { min_level, limit }) => {
                control::render_logs_response(ring, min_level, limit)
            }
            Ok(ControlRequest::Status) => control::render_status_response(
                genl_ready,
                engine.cache_len(),
                metrics_listen,
                ring.dropped(),
            ),
            Err(e) => control::render_error(e),
        };
        let _ = stream.write_all(response.as_bytes());
    }
}

fn handle_metrics(listener: &TcpListener, engine: &mut SteerEngine) {
    while let Ok((mut stream, _)) = listener.accept() {
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let mut head = [0u8; 512];
        let n = stream.read(&mut head).unwrap_or(0);
        if !metrics::is_metrics_request(&head[..n]) {
            continue;
        }
        for action in engine.handle(EngineEvent::MetricsScrapeRequested) {
            if let EngineAction::SendHttpMetricsResponse { body } = action {
                let response = metrics::render_response(&body);
                let _ = stream.write_all(&response);
            }
        }
    }
}

/// Точка входа демона. Ошибки инициализации — exit 1, без «тихого» fail-open
/// для сокетов (GenlClient отсутствие kmod — допустимый fail-open).
pub fn run() -> i32 {
    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| DEFAULT_CONFIG.to_string());
    let cfg = match fs::read_to_string(&config_path) {
        Ok(text) => match parse_config(&text) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("hiawan-steerd: {config_path}: {e}");
                return 1;
            }
        },
        Err(_) => DaemonConfig::default(),
    };
    if !cfg.enabled {
        eprintln!("hiawan-steerd: disabled in {config_path}");
        return 0;
    }
    let cap = cfg.log_buffer_kb.saturating_mul(1024);
    let mut ring = match LogRing::new(cap) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("hiawan-steerd: log buffer: {e}");
            return 1;
        }
    };
    log(&mut ring, LogLevel::Info, "hiawan-steerd starting");

    let epfd = match epoll_create() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("hiawan-steerd: {e}");
            return 1;
        }
    };
    let timer = match setup_timer() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("hiawan-steerd: {e}");
            return 1;
        }
    };
    let signal = match setup_signals() {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("hiawan-steerd: {e}");
            return 1;
        }
    };
    let mut genl_opt = match GenlClient::open() {
        Ok(c) => Some(c),
        Err(e) => {
            log(
                &mut ring,
                LogLevel::Warn,
                &format!("genl open: {e}; fail-open"),
            );
            None
        }
    };
    let genl_ready = genl_opt
        .as_mut()
        .map(|c| c.resolve_family().is_some() && c.register().is_ok())
        .unwrap_or(false);
    log(
        &mut ring,
        if genl_ready {
            LogLevel::Info
        } else {
            LogLevel::Warn
        },
        if genl_ready {
            "genl готов"
        } else {
            "kmod-hiawan нет: fail-open"
        },
    );

    // /run/hiawan — общий каталог IPC (dns.sock, ctl.sock, сокеты плагинов).
    if let Err(e) = fs::create_dir_all("/run/hiawan") {
        eprintln!("hiawan-steerd: mkdir /run/hiawan: {e}");
        return 1;
    }
    let _ = fs::Permissions::from_mode(0o755);
    let _ = fs::set_permissions("/run/hiawan", fs::Permissions::from_mode(0o755));

    let _ = fs::remove_file(&cfg.dns_socket); // stale socket после перезапуска
    let dns = match DnsListener::bind(&cfg.dns_socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hiawan-steerd: DNS UDS: {e}");
            return 1;
        }
    };
    let ctl = match setup_ctl(&cfg.ctl_socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hiawan-steerd: control UDS: {e}");
            return 1;
        }
    };
    let metrics_listener = match setup_metrics(&cfg) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hiawan-steerd: metrics TCP: {e}");
            return 1;
        }
    };

    let gfd = genl_opt.as_ref().map(|c| c.fd()).unwrap_or(-1);
    let dfd = dns.fd();
    let cfd = ctl.as_raw_fd();
    let mfd = metrics_listener.as_raw_fd();
    let mut fds = vec![dfd, cfd, mfd, timer, signal];
    if gfd >= 0 {
        fds.push(gfd);
    }
    for fd in fds {
        if let Err(e) = epoll_add(epfd, fd) {
            eprintln!("hiawan-steerd: {e}");
            return 1;
        }
    }

    let mut engine = SteerEngine::new();
    let mut events = [MaybeUninit::<libc::epoll_event>::uninit(); MAX_EVENTS];
    let mut running = true;
    while running {
        let n = unsafe {
            libc::epoll_wait(
                epfd,
                events.as_mut_ptr() as *mut libc::epoll_event,
                MAX_EVENTS as i32,
                1000,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            log(&mut ring, LogLevel::Error, &format!("epoll_wait: {err}"));
            break;
        }
        for slot in events.iter().take(n as usize) {
            let fd = unsafe { slot.assume_init().u64 } as i32;
            let now = now_ms();
            if gfd >= 0 && fd == gfd {
                if let Some(ref mut genl) = genl_opt {
                    match genl.poll_once() {
                        Ok(packets) => {
                            for event in &packets {
                                feed_packet(&mut engine, genl, event, &mut ring);
                            }
                        }
                        Err(e) => {
                            log(&mut ring, LogLevel::Warn, &format!("genl recv: {e}"));
                        }
                    }
                }
            } else if fd == dfd {
                match dns.poll_once() {
                    Ok(records) => {
                        for rec in records {
                            let _ = engine.handle(EngineEvent::DnsResolved {
                                domain: &rec.domain,
                                ips: &rec.ips,
                                ttl_sec: rec.ttl,
                                now_ms: now,
                            });
                        }
                    }
                    Err(e) => log(&mut ring, LogLevel::Warn, &format!("dns recv: {e}")),
                }
            } else if fd == cfd {
                handle_ctl(&ctl, &engine, &ring, genl_ready, &cfg.metrics_listen);
            } else if fd == mfd {
                handle_metrics(&metrics_listener, &mut engine);
            } else if fd == timer {
                let mut buf = [0u8; 8];
                let _ =
                    unsafe { libc::read(timer, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                let _ = engine.handle(EngineEvent::TimerExpired {
                    timer_id: TimerId::CachePurge,
                    now_ms: now,
                });
                arm_timer(
                    timer,
                    cfg.min_ttl.saturating_mul(1000).max(PURGE_INTERVAL_MS),
                );
            } else if fd == signal {
                let mut buf = [0u8; 128];
                let _ =
                    unsafe { libc::read(signal, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                log(&mut ring, LogLevel::Info, "SIGTERM/SIGINT: выход");
                running = false;
            }
        }
    }
    unsafe {
        libc::close(epfd);
        libc::close(timer);
        libc::close(signal);
    }
    log(&mut ring, LogLevel::Info, "hiawan-steerd stopped");
    0
}
