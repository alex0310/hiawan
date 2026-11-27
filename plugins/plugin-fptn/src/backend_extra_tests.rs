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
    assert_eq!(servers[0].host, "5.6.7.8");
    assert_eq!(servers[1].host, "1.2.3.4");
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
