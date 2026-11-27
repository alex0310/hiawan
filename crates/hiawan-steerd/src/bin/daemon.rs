//! Системная обвязка демона (§25/§26): epoll + timerfd + signalfd,
//! Generic Netlink к `kmod-hiawan`, UDS DNS/control, TCP метрики, супервизор
//! плагинов. Ни одного бизнес-решения: события идут в `hiawan_core::engine`,
//! ответы — из `control`/`metrics`, логи — в `LogRing`.

#[path = "daemon_sup.rs"]
mod daemon_sup;

use hiawan_core::engine::{EngineAction, EngineEvent, FiveTuple, SteerEngine, TimerId};
use hiawan_core::logbuf::{LogLevel, LogRing};
use hiawan_core::mark;
use hiawan_core::metrics;
use hiawan_steerd::config::{parse_config, DaemonConfig};
use hiawan_steerd::genl::{GenlClient, PacketEvent, VerdictMsg};
use hiawan_steerd::peercred::{DenyLimiter, PeerPolicy};
use hiawan_steerd::supervisor::PluginSupervisor;
use hiawan_steerd::warp_runtime::WarpRuntime;
use std::fs;
use std::mem::MaybeUninit;
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;

const DEFAULT_CONFIG: &str = "/etc/config/hiawan";
const MAX_EVENTS: usize = 32;
pub(super) const PURGE_INTERVAL_MS: u64 = 60_000;

pub(super) fn now_ms() -> u64 {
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
        it_value: hiawan_steerd::timer::timer_value(interval_ms),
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
        libc::sigaddset(&mut set, libc::SIGHUP);
        libc::sigaddset(&mut set, libc::SIGCHLD);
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
    let _ = fs::remove_file(path);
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
    let tuple = FiveTuple {
        src_ip: event.src_ip,
        dst_ip: event.dst_ip,
        src_port: event.src_port,
        dst_port: event.dst_port,
        l4_proto: event.l4_proto,
        l3_family: event.l3_family,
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
            ct_id,
            tuple,
            new_ctmark,
        } = action
        {
            let mut verdict = VerdictMsg::new(
                ct_id,
                mark::route_id(new_ctmark),
                mark::tag(new_ctmark),
                mark::is_bypass(new_ctmark),
                mark::is_drop(new_ctmark),
            );
            verdict.src_ip = tuple.src_ip;
            verdict.dst_ip = tuple.dst_ip;
            verdict.src_port = tuple.src_port;
            verdict.dst_port = tuple.dst_port;
            verdict.l4_proto = tuple.l4_proto;
            verdict.l3_family = tuple.l3_family;
            if let Err(e) = genl.set_verdict(&verdict) {
                log(ring, LogLevel::Warn, &format!("set_verdict: {e}"));
            }
        }
    }
}

fn drain_signalfd(fd: i32) -> Vec<libc::signalfd_siginfo> {
    let mut out = Vec::new();
    loop {
        let mut info = MaybeUninit::<libc::signalfd_siginfo>::uninit();
        let n = unsafe {
            libc::read(
                fd,
                info.as_mut_ptr() as *mut libc::c_void,
                std::mem::size_of::<libc::signalfd_siginfo>(),
            )
        };
        if n as usize != std::mem::size_of::<libc::signalfd_siginfo>() {
            break;
        }
        out.push(unsafe { info.assume_init() });
    }
    out
}

/// Точка входа демона.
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

    if let Err(e) = fs::create_dir_all("/run/hiawan") {
        eprintln!("hiawan-steerd: mkdir /run/hiawan: {e}");
        return 1;
    }
    let _ = fs::set_permissions("/run/hiawan", fs::Permissions::from_mode(0o755));

    let isolation = hiawan_steerd::plugin_isolation::IsolationConfig {
        enabled: cfg.plugin_isolation,
        dnsd_uid: cfg.dnsd_uid,
        dnsd_gid: cfg.dnsd_gid,
    };
    let peer_policy = PeerPolicy::new(cfg.allowed_uids.clone(), cfg.allowed_gids.clone());
    let mut dns = match hiawan_steerd::dns_setup::dns_listener(
        &cfg.dns_socket,
        &cfg.allowed_uids,
        &cfg.allowed_gids,
        &isolation,
    ) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("hiawan-steerd: {e}");
            return 1;
        }
    };
    let mut ctl_deny = DenyLimiter::default();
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
    let mut fds = vec![cfd, mfd, timer, signal];
    if gfd >= 0 {
        fds.push(gfd);
    }
    for fd in fds {
        if let Err(e) = epoll_add(epfd, fd) {
            eprintln!("hiawan-steerd: {e}");
            return 1;
        }
    }
    // dns.register_epoll сохраняет epfd: принятые соединения регистрируются в
    // нём же и не теряются, если клиент пишет NDJSON позже connect().
    if let Err(e) = dns.register_epoll(epfd) {
        eprintln!("hiawan-steerd: dns epoll: {e}");
        return 1;
    }

    let scfg = daemon_sup::sup_config(&cfg);
    let mut supervisor = PluginSupervisor::new();
    supervisor.set_epfd(epfd);
    let mut engine = SteerEngine::new();
    let mut warp = WarpRuntime::default();
    let mut last_rss_check_ms = now_ms();
    let _ = daemon_sup::apply_spec(&mut supervisor, &scfg, &mut ring, &mut engine, now_ms());
    daemon_sup::refresh_warp(&scfg, &mut warp, now_ms());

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
                        Err(e) => log(&mut ring, LogLevel::Warn, &format!("genl recv: {e}")),
                    }
                }
            } else if fd == dfd || dns.owns_fd(fd) {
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
                for cred in dns.take_denied() {
                    log(
                        &mut ring,
                        LogLevel::Warn,
                        &format!(
                            "dns denied pid={} uid={} gid={}; body not read",
                            cred.pid, cred.uid, cred.gid
                        ),
                    );
                }
            } else if fd == cfd {
                daemon_sup::handle_ctl(&mut daemon_sup::CtlContext {
                    listener: &ctl,
                    engine: &mut engine,
                    ring: &mut ring,
                    genl_ready,
                    metrics_listen: &cfg.metrics_listen,
                    peer_policy: &peer_policy,
                    deny_limiter: &mut ctl_deny,
                    supervisor: &mut supervisor,
                    scfg: &scfg,
                    warp: &mut warp,
                });
            } else if fd == mfd {
                daemon_sup::handle_metrics(&metrics_listener, &mut engine, &supervisor, &warp);
            } else if fd == timer {
                let mut buf = [0u8; 8];
                let _ =
                    unsafe { libc::read(timer, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                let _ = engine.handle(EngineEvent::TimerExpired {
                    timer_id: TimerId::CachePurge,
                    now_ms: now,
                });
                daemon_sup::handle_tick(
                    &mut supervisor,
                    &scfg,
                    &mut ring,
                    now,
                    &mut last_rss_check_ms,
                );
                let next =
                    daemon_sup::next_timer_ms(&cfg, &supervisor, now_ms(), last_rss_check_ms);
                arm_timer(timer, next);
            } else if fd == signal {
                for info in drain_signalfd(signal) {
                    let sig = info.ssi_signo as i32;
                    if sig == libc::SIGCHLD {
                        daemon_sup::handle_sigchld(&mut supervisor, &mut ring, now_ms());
                    } else if sig == libc::SIGHUP {
                        log(&mut ring, LogLevel::Info, "SIGHUP: apply spec");
                        let _ = daemon_sup::apply_spec(
                            &mut supervisor,
                            &scfg,
                            &mut ring,
                            &mut engine,
                            now_ms(),
                        );
                        daemon_sup::refresh_warp(&scfg, &mut warp, now_ms());
                    } else if sig == libc::SIGTERM || sig == libc::SIGINT {
                        log(&mut ring, LogLevel::Info, "SIGTERM/SIGINT: выход");
                        running = false;
                    }
                }
            } else if supervisor.fptn_fd() == Some(fd) {
                let mut sink = |m: &str| {
                    if m.contains("error") || m.contains("failed") || m.contains("cleaned") {
                        log(&mut ring, LogLevel::Warn, m);
                    } else {
                        log(&mut ring, LogLevel::Info, m);
                    }
                };
                supervisor.handle_fptn_fd(now, &mut sink);
            }
        }
        // Переоценить таймер после событий (apply/sigchld могут создать дедлайны).
        let next = daemon_sup::next_timer_ms(&cfg, &supervisor, now_ms(), last_rss_check_ms);
        arm_timer(timer, next);
    }

    daemon_sup::shutdown_plugins(&mut supervisor, &scfg, &mut ring);
    unsafe {
        libc::close(epfd);
        libc::close(timer);
        libc::close(signal);
    }
    log(&mut ring, LogLevel::Info, "hiawan-steerd stopped");
    0
}
