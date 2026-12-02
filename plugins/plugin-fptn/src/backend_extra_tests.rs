//! Вынесенные тесты стратегий/времени жизни туннеля.

use super::*;

#[test]
fn select_login_target_honours_connection_strategy() {
    let cfg = test_cfg();
    let (servers, _) = super::select_login_target_with_strategy(
        &cfg,
        "",
        "",
        crate::strategy::Strategy::DualRolling,
        1,
    )
    .unwrap();
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].host, "1.2.3.4");
    assert_eq!(servers[1].host, "5.6.7.8");
}

#[test]
fn relay_loop_rotates_on_tunnel_lifetime() {
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    let stop = Arc::new(AtomicBool::new(false));
    relay_loop(
        MockTun::default(),
        MockWs::default(),
        test_assigned(),
        None,
        Some(std::time::Duration::from_secs(0)),
        &stop,
        &snap,
    );
    assert_eq!(snap.lock().unwrap().state, "reconnecting");
}

#[test]
fn pick_login_candidates_covers_full_upstream_token() {
    let cfg = test_cfg();
    let one = &cfg.servers[0];
    let servers: Vec<crate::config::ServerInfo> = (0..MAX_LOGIN_CANDIDATES + 4)
        .map(|i| crate::config::ServerInfo {
            name: format!("S{i}"),
            ..one.clone()
        })
        .collect();
    let picked = pick_login_candidates(&servers);
    // Poland-1 is the 11th node in the current token, so "first 8" was not
    // enough. Cover the whole token while keeping the cap bounded.
    assert_eq!(picked.len(), MAX_LOGIN_CANDIDATES);
    assert_eq!(
        picked.last().unwrap().name,
        format!("S{}", MAX_LOGIN_CANDIDATES - 1)
    );
}

#[test]
fn relay_loop_executes_poll_iteration_before_shutdown() {
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let delayed = stop.clone();
    let watcher = thread::spawn(move || {
        thread::sleep(std::time::Duration::from_millis(20));
        delayed.store(true, Ordering::Relaxed);
    });
    relay_loop(
        MockTun::default(),
        MockWs::default(),
        test_assigned(),
        None,
        None,
        &stop,
        &snap,
    );
    watcher.join().unwrap();
}

struct PipeWs {
    fd: RawFd,
    writable: bool,
    frames: VecDeque<Frame>,
    fail_next: bool,
}

impl RelayWs for PipeWs {
    fn raw_fd(&self) -> RawFd {
        self.fd
    }
    fn wants_write(&self) -> bool {
        self.writable
    }
    fn read_tls_from_socket(&mut self) -> std::io::Result<usize> {
        Ok(1)
    }
    fn pull_plaintext(&mut self) -> std::io::Result<()> {
        Ok(())
    }
    fn flush_tls(&mut self) -> std::io::Result<()> {
        Ok(())
    }
    fn next_frame(&mut self) -> std::io::Result<Option<Frame>> {
        if self.fail_next {
            return Err(std::io::Error::other("frame"));
        }
        Ok(self.frames.pop_front())
    }
    fn send_binary(&mut self, _data: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn send_ping(&mut self, _data: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn send_pong(&mut self, _data: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn relay_loop_handles_readable_and_writable_ws() {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { libc::write(fds[1], b"x".as_ptr().cast(), 1) }, 1);

    let ws = PipeWs {
        fd: fds[0],
        writable: true,
        frames: VecDeque::from([Frame::Pong(Vec::new())]),
        fail_next: false,
    };
    let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let delayed = stop.clone();
    let watcher = thread::spawn(move || {
        thread::sleep(std::time::Duration::from_millis(20));
        delayed.store(true, Ordering::Relaxed);
    });
    relay_loop(
        MockTun::default(),
        ws,
        test_assigned(),
        None,
        None,
        &stop,
        &snap,
    );
    watcher.join().unwrap();
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
    assert_eq!(snap.lock().unwrap().rx_bytes, 1);
}

fn delayed_stop() -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let delayed = stop.clone();
    thread::spawn(move || {
        thread::sleep(std::time::Duration::from_millis(20));
        delayed.store(true, Ordering::Relaxed);
    });
    stop
}

#[test]
fn relay_loop_flushes_writable_ws() {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let ws = PipeWs {
        fd: fds[1],
        writable: true,
        frames: VecDeque::new(),
        fail_next: false,
    };
    relay_loop(
        MockTun::default(),
        ws,
        test_assigned(),
        None,
        None,
        &delayed_stop(),
        &Arc::new(Mutex::new(TunnelSnapshot::default())),
    );
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
}

#[test]
fn relay_loop_handles_close_and_frame_errors() {
    for (frames, fail_next, expected) in [
        (VecDeque::from([Frame::Close]), false, "down"),
        (VecDeque::new(), true, "error"),
    ] {
        let ws = PipeWs {
            fd: -1,
            writable: false,
            frames,
            fail_next,
        };
        let snap = Arc::new(Mutex::new(TunnelSnapshot::default()));
        relay_loop(
            MockTun::default(),
            ws,
            test_assigned(),
            None,
            None,
            &delayed_stop(),
            &snap,
        );
        assert_eq!(snap.lock().unwrap().state, expected);
    }
}

#[test]
fn relay_loop_drains_tun_into_ws_batch() {
    let mut tun = MockTun::default();
    tun.packets.push_back(vec![0x45, 0, 0, 0]);
    let ws = MockWs::default();
    relay_loop(
        tun,
        ws,
        test_assigned(),
        None,
        None,
        &delayed_stop(),
        &Arc::new(Mutex::new(TunnelSnapshot::default())),
    );
}
