//! Вынесенные тесты жизненного цикла fptn: epoll, connect, IO-ошибки.

use super::*;

#[test]
fn sync_epoll_adds_modifies_and_removes_registration() {
    let p = tmp_sock("epoll");
    let mut rt = FptnRuntime::new(p.clone());
    let epfd = unsafe { libc::epoll_create1(0) };
    assert!(epfd >= 0);
    rt.set_epfd(epfd);
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    rt.client.set_fd_for_test(a.into_raw_fd(), true);

    rt.sync_epoll(&mut log);
    assert_eq!(rt.registered_fd, rt.client.fd());

    // Повторный sync с тем же fd переходит в EPOLL_CTL_MOD; wants_write=true
    // добавляет EPOLLOUT.
    rt.client.queue_line("{}\n");
    rt.sync_epoll(&mut log);

    rt.client.close();
    rt.sync_epoll(&mut log);
    assert_eq!(rt.registered_fd, None);
    drop(b);
    unsafe { libc::close(epfd) };
    let _ = std::fs::remove_file(&p);
}

#[test]
fn lifecycle_skips_when_disabled_and_handles_connected_peer() {
    let p = tmp_sock("lifecycle2");
    let mut rt = FptnRuntime::new(p.clone());
    let mut net = test_pair();

    rt.on_plugin_started(1000, &mut log);
    rt.tick(1000, &mut log);
    rt.on_plugin_stopping(&mut net, &mut log);
    rt.on_rpc_lost(&mut net, 1000, &mut log);
    rt.on_plugin_crash(&mut net, 1000, &mut log);
    assert_eq!(rt.phase, FptnPhase::Idle);

    rt.configure(Some(cfg()));
    rt.phase = FptnPhase::Running;
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    rt.client.set_fd_for_test(a.into_raw_fd(), true);
    rt.on_plugin_stopping(&mut net, &mut log);
    assert_eq!(rt.phase, FptnPhase::Idle);

    let (a2, b2) = std::os::unix::net::UnixStream::pair().unwrap();
    rt.client.set_fd_for_test(a2.into_raw_fd(), true);
    rt.shutdown(&mut net, &mut log);
    assert_eq!(rt.phase, FptnPhase::Idle);
    drop(b);
    drop(b2);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn tick_covers_connecting_refused_and_bad_path() {
    let p = tmp_sock("tick1");
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    rt.phase = FptnPhase::WaitingSocket;
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    rt.client.set_fd_for_test(a.into_raw_fd(), false);
    rt.tick(1000, &mut log);
    assert_eq!(rt.phase, FptnPhase::Connecting);
    drop(b);

    // Нет сокета по адресу: try_connect возвращает Ok(false).
    let p2 = tmp_sock("tick2");
    let path2 = p2.clone();
    let _ = std::fs::remove_file(&p2);
    let mut rt2 = FptnRuntime::new(path2);
    rt2.configure(Some(cfg()));
    rt2.phase = FptnPhase::WaitingSocket;
    rt2.tick(1000, &mut log);
    assert_eq!(rt2.next_connect_ms, 2000);

    // Слишком длинный путь: try_connect возвращает Err.
    let long = PathBuf::from(format!("/tmp/{}", "x".repeat(200)));
    let mut rt3 = FptnRuntime::new(long);
    rt3.configure(Some(cfg()));
    rt3.phase = FptnPhase::WaitingSocket;
    let _ = take_log();
    rt3.tick(1000, &mut log);
    assert!(take_log().iter().any(|l| l.contains("bad socket path")));
    let _ = std::fs::remove_file(&p);
}

#[test]
fn send_start_covers_disconnected_and_write_failure() {
    let p = tmp_sock("start");
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    rt.send_start(&mut log);
    assert_eq!(rt.phase, FptnPhase::Failed);

    // Peer закрыт: send_start успешно очередит запрос, но flush_write падает.
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(b);
    rt.client.set_fd_for_test(a.into_raw_fd(), true);
    rt.send_start(&mut log);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn handle_fd_event_covers_write_read_errors_event_loop_and_connect_error() {
    let p = tmp_sock("fdevent");
    let mut rt = FptnRuntime::new(p.clone());
    rt.configure(Some(cfg()));
    rt.phase = FptnPhase::Running;
    let mut net = test_pair();

    // Ошибка записи: fd с закрытым peer и непустой write_buf.
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(b);
    rt.client.set_fd_for_test(a.into_raw_fd(), true);
    rt.client.queue_line("{}\n");
    rt.handle_fd_event(&mut net, 1000, &mut log);
    assert_eq!(rt.phase, FptnPhase::WaitingSocket);

    // Ошибка чтения (EOF).
    let (a2, b2) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(b2);
    rt.client.set_fd_for_test(a2.into_raw_fd(), true);
    rt.handle_fd_event(&mut net, 2000, &mut log);

    // Ошибка finish_connect: невалидный fd с connecting=true.
    let (a3, b3) = std::os::unix::net::UnixStream::pair().unwrap();
    let bad_fd = a3.into_raw_fd();
    rt.client.set_fd_for_test(bad_fd, false);
    rt.client.set_connecting_for_test(true);
    unsafe { libc::close(bad_fd) };
    rt.handle_fd_event(&mut net, 3000, &mut log);
    drop(b3);

    // Успешная доставка уведомления: State(connected) применяет маршруты.
    let (a4, mut b4) = std::os::unix::net::UnixStream::pair().unwrap();
    rt.client.set_fd_for_test(a4.into_raw_fd(), true);
    b4.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"fptn.state\",\"params\":{\"state\":\"connected\",\"tun\":\"lo\",\"ipv4\":null,\"ipv6\":null,\"reason\":null}}\n").unwrap();
    rt.handle_fd_event(&mut net, 4000, &mut log);
    assert_eq!(rt.tun.as_deref(), Some("lo"));

    let _ = std::fs::remove_file(&p);
}
