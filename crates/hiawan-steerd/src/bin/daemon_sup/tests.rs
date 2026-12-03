use super::*;
use hiawan_core::dns_cache::IpAddr;
use hiawan_core::engine::{EngineAction, EngineEvent, FiveTuple, SteerEngine};
use hiawan_steerd::peercred::{DenyLimiter, PeerPolicy};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};

fn tmp_scfg(name: &str, text: &str) -> (SupervisorConfig, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("hiawan-warp-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("spec.json");
    fs::write(&path, text).unwrap();
    (
        SupervisorConfig {
            spec_path: path.to_str().unwrap().to_string(),
            ctl_socket: String::new(),
            dns_socket: String::new(),
            allow_unsigned_plugins: false,
            require_manifests: false,
            require_manifest_signatures: false,
            require_index_signatures: false,
            index_path: "/etc/hiawan/index.json".to_string(),
            index_sig_path: "/etc/hiawan/index.json.sig".to_string(),
            plugin_base_dir: "/usr/libexec/hiawan".to_string(),
            isolation: hiawan_steerd::plugin_isolation::IsolationConfig::default(),
        },
        dir,
    )
}

#[test]
fn ctl_rejects_oversized_frame_without_draining_body() {
    let dir = std::env::temp_dir().join("hiawan-ctl-frame-test");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ctl.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut client = UnixStream::connect(&path).unwrap();
    client
        .write_all(&vec![b'x'; hiawan_steerd::control::MAX_CONTROL_FRAME + 64])
        .unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();

    let mut sup = PluginSupervisor::new();
    let mut ring = LogRing::new(4 * hiawan_core::logbuf::LOG_SLOT_SIZE).unwrap();
    let mut engine = SteerEngine::new();
    let mut warp = WarpRuntime::default();
    let mut limiter = DenyLimiter::default();
    let policy = PeerPolicy::new(vec![unsafe { libc::getuid() }], vec![]);
    let scfg = SupervisorConfig {
        spec_path: dir.join("spec.json").to_string_lossy().into_owned(),
        ctl_socket: path.to_string_lossy().into_owned(),
        dns_socket: String::new(),
        allow_unsigned_plugins: false,
        require_manifests: false,
        require_manifest_signatures: false,
        require_index_signatures: false,
        index_path: "/etc/hiawan/index.json".to_string(),
        index_sig_path: "/etc/hiawan/index.json.sig".to_string(),
        plugin_base_dir: "/usr/libexec/hiawan".to_string(),
        isolation: hiawan_steerd::plugin_isolation::IsolationConfig::default(),
    };
    handle_ctl(&mut CtlContext {
        listener: &listener,
        engine: &mut engine,
        ring: &mut ring,
        genl_ready: false,
        metrics_listen: "127.0.0.1:9842",
        peer_policy: &policy,
        deny_limiter: &mut limiter,
        supervisor: &mut sup,
        scfg: &scfg,
        warp: &mut warp,
    });

    let mut reply = [0u8; 512];
    let n = client.read(&mut reply).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&reply[..n]).unwrap();
    assert!(value["error"]["message"]
        .as_str()
        .unwrap()
        .contains("слишком большой"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn refresh_warp_bad_spec_does_not_touch_tunnel() {
    let (scfg, dir) = tmp_scfg("bad", "not json");
    let mut warp = WarpRuntime::default();
    warp.enabled = true;
    warp.mark_up(7);
    refresh_warp(&scfg, &mut warp, 8);
    assert!(warp.enabled);
    assert_eq!(warp.state, "up");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn refresh_warp_disabled_keeps_tunnel_down() {
    let (scfg, dir) = tmp_scfg(
        "off",
        r#"{"version":2,"lan":{"devices":["br-lan"]},"outputs":{"d":{"kind":"direct"}},"rules":[]}"#,
    );
    let mut warp = WarpRuntime::default();
    refresh_warp(&scfg, &mut warp, 8);
    assert!(!warp.enabled);
    assert_eq!(warp.state, "down");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn warp_command_rejects_disabled_up() {
    let (scfg, dir) = tmp_scfg(
        "cmd",
        r#"{"version":2,"lan":{"devices":["br-lan"]},"outputs":{"d":{"kind":"direct"}},"rules":[]}"#,
    );
    let mut warp = WarpRuntime::default();
    let reply = warp_command(&scfg, &mut warp, true, 8);
    assert!(reply.contains("\"ok\":false"));
    assert_eq!(warp.state, "error");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn degraded_apply_still_installs_route_policy() {
    let dir = std::env::temp_dir().join("hiawan-daemon-sup-policy");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("vpn.txt"), "ifconfig.me\n").unwrap();
    let path = dir.join("spec.json");
    fs::write(
        &path,
        r#"{
          "version": 2,
          "lan": { "devices": ["br-lan"] },
          "lists": { "vpn": { "domains_file": "vpn.txt" } },
          "outputs": {
            "direct": { "kind": "direct" },
            "fptn": { "kind": "plugin", "plugin": "fptn", "access_token": "x" }
          },
          "plugins": { "allow": ["fptn"] },
          "rules": [
            { "name": "vpn", "out": "fptn", "to": ["vpn"] },
            { "name": "all", "out": "direct", "to": ["all"] }
          ]
        }"#,
    )
    .unwrap();
    let scfg = SupervisorConfig {
        spec_path: path.to_str().unwrap().to_string(),
        ctl_socket: String::new(),
        dns_socket: String::new(),
        allow_unsigned_plugins: false, // плагин будет отклонён → degraded
        require_manifests: false,
        require_manifest_signatures: false,
        require_index_signatures: false,
        index_path: "/etc/hiawan/index.json".to_string(),
        index_sig_path: "/etc/hiawan/index.json.sig".to_string(),
        plugin_base_dir: "/usr/libexec/hiawan".to_string(),
        isolation: hiawan_steerd::plugin_isolation::IsolationConfig::default(),
    };
    let mut sup = PluginSupervisor::new();
    let mut ring = LogRing::new(4096).unwrap();
    let mut engine = SteerEngine::new();
    let out = apply_spec(&mut sup, &scfg, &mut ring, &mut engine, 1000);
    assert!(out.ok);
    assert!(out.degraded || sup.status_degraded());

    let ip = IpAddr::V4([34, 160, 111, 145]);
    engine.handle(EngineEvent::DnsResolved {
        domain: "ifconfig.me",
        ips: &[ip],
        ttl_sec: 300,
        now_ms: 1000,
    });
    let actions = engine.handle(EngineEvent::PacketCaptured {
        ct_id: 7,
        tuple: FiveTuple {
            src_ip: [0; 16],
            dst_ip: [34, 160, 111, 145, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_port: 1234,
            dst_port: 80,
            l4_proto: 6,
            l3_family: 2,
        },
        packet_num: 1,
        payload: &[],
        current_ctmark: 0,
        now_ms: 1000,
    });
    let route = actions.iter().find_map(|a| match a {
        EngineAction::SetCtVerdict { new_ctmark, .. } => Some((*new_ctmark >> 16) & 0xff),
        _ => None,
    });
    assert_eq!(route, Some(1));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn warp_command_reports_missing_profile_without_spawning_ctl() {
    let dir = std::env::temp_dir().join(format!("hiawan-warp-missing-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let profile = dir.join("absent-warp.json");
    let spec = format!(
        r#"{{"version":2,"lan":{{"devices":["br-lan"]}},"masque":{{"enabled":true,"config":"{}"}},"outputs":{{"d":{{"kind":"direct"}}}},"rules":[]}}"#,
        profile.display()
    );
    let (scfg, _) = tmp_scfg("missing-profile", &spec);
    // tmp_scfg пишет spec в свой каталог; путь профиля намеренно не существует.
    let mut warp = hiawan_steerd::warp_runtime::WarpRuntime::default();
    let reply = warp_command(&scfg, &mut warp, true, 9);
    assert!(reply.contains("\"ok\":false"));
    assert!(warp.error.contains("профиль WARP не найден"));
    assert_eq!(warp.state, "error");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn warp_error_is_logged_once() {
    use hiawan_core::logbuf::{LogLevel, LogRing};

    let mut ring = LogRing::new(1024).unwrap();
    let mut warp = hiawan_steerd::warp_runtime::WarpRuntime::default();
    warp.mark_error("профиль WARP не найден", 1);
    log_warp_error(&mut ring, &warp, 5);
    log_warp_error(&mut ring, &warp, 6);
    let logs = ring.get_logs(LogLevel::Warn, 10);
    assert_eq!(logs.len(), 1);
    assert!(logs[0].message.contains("профиль WARP не найден"));
}
