use super::*;

#[test]
fn parse_cidr_cases() {
    assert_eq!(
        parse_cidr("10.0.0.1/24", 24),
        Some(("10.0.0.1".parse().unwrap(), 24))
    );
    assert_eq!(
        parse_cidr("10.0.0.1", 24),
        Some(("10.0.0.1".parse().unwrap(), 24))
    );
    assert_eq!(parse_cidr("", 24), None);
    assert_eq!(
        parse_cidr_v6("fd00::1/64", 64),
        Some(("fd00::1".parse().unwrap(), 64))
    );
    assert_eq!(parse_cidr_v6("", 64), None);
}

fn test_cfg() -> crate::config::ClientConfig {
    let json = r#"{"version":1,"service_name":"s","username":"u","password":"p","servers":[{"name":"A","host":"1.2.3.4","port":443},{"name":"B","host":"5.6.7.8","port":443}]}"#;
    let token = format!("fptn://{}", crate::util::base64_encode(json.as_bytes()));
    crate::config::ClientConfig::parse_token(&token).unwrap()
}

#[test]
fn select_login_target_defaults_to_google_com_sni() {
    let cfg = test_cfg();
    let (servers, sni) = select_login_target(&cfg, "", "").unwrap();
    // All servers in token order, and a DNS decoy (never an IP literal).
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].host, "1.2.3.4");
    assert_eq!(sni, "google.com");
}

#[test]
fn select_login_target_honours_preferences() {
    let cfg = test_cfg();
    let (servers, sni) = select_login_target(&cfg, "  b ", "decoy.example").unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].host, "5.6.7.8");
    assert_eq!(sni, "decoy.example");
    assert!(select_login_target(&cfg, "missing", "").is_err());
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
fn login_race_reports_empty_and_unreachable() {
    let sni = "google.com";
    assert!(login_race(&[], sni, "u", "p", true, Duration::from_millis(50), 0).is_err());

    let cfg = test_cfg();
    let (servers, _) = select_login_target(&cfg, "", "").unwrap();
    // 127.0.0.1:1 refuses connections immediately; all workers fail fast.
    let down: Vec<crate::config::ServerInfo> = servers
        .into_iter()
        .map(|mut s| {
            s.host = "127.0.0.1".into();
            s.port = 1;
            s
        })
        .collect();
    assert!(login_race(&down, sni, "u", "p", true, Duration::from_millis(50), 0).is_err());
}

#[test]
fn snapshot_defaults_and_poll() {
    let mut b = RealFptnBackend::new();
    let s = b.status();
    assert_eq!(s.state, "down");
    let st = b.poll_state();
    assert_eq!(st.as_ref().map(|n| n.state.as_str()), Some("down"));
    assert!(b.poll_state().is_none());
    assert!(b.poll_stats().is_none());
}
