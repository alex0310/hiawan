//! Тесты ветвей запуска плагина с инъецированными системными операциями.

use super::*;
use crate::supervisor::RuntimePlugin;
use std::cell::RefCell;

#[derive(Debug)]
struct FakeProbe {
    sig: bool,
    verify: Result<(), String>,
    manifest: Result<(), String>,
    prepare: Result<(), String>,
    chown: Result<(), String>,
    spawn: Result<i32, String>,
    ready: bool,
    killed: RefCell<Vec<i32>>,
    cleaned: RefCell<Vec<String>>,
}

impl Default for FakeProbe {
    fn default() -> Self {
        FakeProbe {
            sig: false,
            verify: Ok(()),
            manifest: Ok(()),
            prepare: Ok(()),
            chown: Ok(()),
            spawn: Ok(4242),
            ready: true,
            killed: RefCell::new(Vec::new()),
            cleaned: RefCell::new(Vec::new()),
        }
    }
}

impl StartProbe for FakeProbe {
    fn sig_exists(&self, _name: &str) -> bool {
        self.sig
    }

    fn verify_signature(&self, _name: &str) -> Result<(), String> {
        self.verify.clone()
    }

    fn check_manifest(&self, _name: &str, _require_signature: bool) -> Result<(), String> {
        self.manifest.clone()
    }

    fn prepare_runtime(
        &self,
        _name: &str,
        _dns: Option<&serde_json::Value>,
        _box: Option<&BoxPluginConfig>,
    ) -> Result<(), String> {
        self.prepare.clone()
    }

    fn chown_runtime(&self, _name: &str, _uid: u32, _gid: u32) -> Result<(), String> {
        self.chown.clone()
    }

    fn cleanup_socket(&self, name: &str) {
        self.cleaned.borrow_mut().push(name.to_string());
    }

    fn spawn(&self, _name: &str, _cfg: &SupervisorConfig) -> Result<i32, String> {
        self.spawn.clone()
    }

    fn wait_ready(&self, _name: &str, _timeout_ms: u64) -> bool {
        self.ready
    }

    fn kill(&self, pid: i32) {
        self.killed.borrow_mut().push(pid);
    }
}

fn cfg(allow_unsigned: bool, require_manifests: bool, require_index: bool) -> SupervisorConfig {
    SupervisorConfig {
        spec_path: "/nope".into(),
        ctl_socket: "/run/hiawan/ctl.sock".into(),
        dns_socket: "/run/hiawan/dns.sock".into(),
        allow_unsigned_plugins: allow_unsigned,
        require_manifests,
        require_manifest_signatures: false,
        require_index_signatures: require_index,
        index_path: "/nope/index.json".into(),
        index_sig_path: "/nope/index.json.sig".into(),
        plugin_base_dir: "/usr/libexec/hiawan".into(),
        isolation: crate::plugin_isolation::IsolationConfig::default(),
    }
}

fn supervisor(name: &str) -> PluginSupervisor {
    let mut s = PluginSupervisor::new();
    s.plugins
        .insert(name.into(), RuntimePlugin::new(name.into(), 1));
    s
}

fn run(probe: &FakeProbe, name: &str, c: &SupervisorConfig) -> Vec<String> {
    let mut s = supervisor(name);
    let mut logs = Vec::new();
    s.try_start_with(probe, name, c, None, 1000, &mut |m| {
        logs.push(m.to_string())
    });
    logs
}

#[test]
fn backoff_uses_exponential_deadline() {
    let mut s = supervisor("x");
    {
        let p = s.plugins.get_mut("x").unwrap();
        backoff(p, 1000);
        assert_eq!(p.failures, 1);
        assert_eq!(p.deadline_ms, Some(1000 + backoff_ms(0)));
        backoff(p, 2000);
        assert_eq!(p.failures, 2);
        assert_eq!(p.deadline_ms, Some(2000 + backoff_ms(1)));
    }
    assert!(s.status_degraded());
}

#[test]
fn index_and_manifest_failures_go_backoff() {
    let logs = run(&FakeProbe::default(), "x", &cfg(true, false, true));
    assert!(logs
        .iter()
        .any(|l| l.contains("нет подписанного index.json")));

    let probe = FakeProbe {
        manifest: Err("manifest".into()),
        ..FakeProbe::default()
    };
    let logs = run(&probe, "x", &cfg(true, true, false));
    assert!(logs.iter().any(|l| l.contains("manifest")));
}

#[test]
fn signature_failures_and_unsigned_forbidden_go_backoff() {
    let probe = FakeProbe {
        sig: true,
        verify: Err("подпись".into()),
        ..FakeProbe::default()
    };
    let logs = run(&probe, "x", &cfg(true, false, false));
    assert!(logs.iter().any(|l| l.contains("подпись")));

    let logs = run(&FakeProbe::default(), "x", &cfg(false, false, false));
    assert!(logs.iter().any(|l| l.contains("unsigned запрещён")));

    let probe = FakeProbe {
        sig: true,
        ..FakeProbe::default()
    };
    let logs = run(&probe, "x", &cfg(true, false, false));
    assert!(logs.iter().any(|l| l.contains("готов pid=4242")));
}

#[test]
fn runtime_and_chown_failures_go_backoff() {
    let probe = FakeProbe {
        prepare: Err("runtime".into()),
        ..FakeProbe::default()
    };
    let logs = run(&probe, "x", &cfg(true, false, false));
    assert!(logs.iter().any(|l| l.contains("runtime dir")));

    let probe = FakeProbe {
        chown: Err("chown".into()),
        ..FakeProbe::default()
    };
    let mut c = cfg(true, false, false);
    c.isolation.enabled = true;
    let logs = run(&probe, "dnsd", &c);
    assert!(logs.iter().any(|l| l.contains("runtime chown")));
}

#[test]
fn spawn_success_ready_timeout_and_spawn_error() {
    let mut s = supervisor("box");
    s.try_start_with(
        &FakeProbe::default(),
        "box",
        &cfg(true, false, false),
        None,
        1000,
        &mut |_| {},
    );
    assert!(matches!(
        s.plugins["box"].entry.state,
        PluginState::Running { pid: 4242 }
    ));
    assert_eq!(s.plugins["box"].failures, 0);

    let probe = FakeProbe {
        ready: false,
        ..FakeProbe::default()
    };
    let mut s = supervisor("x");
    s.try_start_with(
        &probe,
        "x",
        &cfg(true, false, false),
        None,
        1000,
        &mut |_| {},
    );
    assert_eq!(*probe.killed.borrow(), vec![4242]);
    assert!(matches!(
        s.plugins["x"].entry.state,
        PluginState::Backoff { failures: 1 }
    ));

    let probe = FakeProbe {
        spawn: Err("spawn".into()),
        ..FakeProbe::default()
    };
    let logs = run(&probe, "x", &cfg(true, false, false));
    assert!(logs.iter().any(|l| l.contains("spawn:")));
}

#[test]
fn box_profile_lookup_covers_find_closure() {
    use crate::plugins::BoxPluginConfig;

    let mut s = supervisor("x");
    s.last_box_configs.push(BoxPluginConfig {
        output_name: "x".into(),
        profile_json: r#"{"outbound_kind":"socks5"}"#.into(),
        route_id: 1,
    });
    let probe = FakeProbe::default();
    let mut logs = Vec::new();
    s.try_start_with(
        &probe,
        "x",
        &cfg(true, false, false),
        None,
        1000,
        &mut |m| logs.push(m.to_string()),
    );
    assert!(logs.iter().any(|l| l.contains("готов pid=4242")));
}

#[test]
fn unknown_and_unwanted_plugins_are_noops() {
    let mut s = PluginSupervisor::new();
    let mut logs = Vec::new();
    s.try_start_with(
        &FakeProbe::default(),
        "missing",
        &cfg(true, false, false),
        None,
        1000,
        &mut |m| logs.push(m.to_string()),
    );
    assert!(logs.is_empty());

    let mut s = supervisor("x");
    s.plugins.get_mut("x").unwrap().want_running = false;
    s.try_start_with(
        &FakeProbe::default(),
        "x",
        &cfg(true, false, false),
        None,
        1000,
        &mut |_| {},
    );
    assert_eq!(s.plugins["x"].entry.state, PluginState::Stopped);
}

#[test]
fn reject_tail_covers_budget_counters() {
    let mut s = supervisor("x");
    backoff(s.plugins.get_mut("x").unwrap(), 1000);
    s.reject_tail(true, true);
    assert_eq!(s.rss_budget_rejections, 1);
    assert!(s.degraded);
}

#[test]
fn real_probe_error_paths_need_no_root() {
    let probe = RealProbe;
    assert!(!probe.sig_exists("no-such-plugin-sig"));
    assert!(probe.verify_signature("no-such-plugin").is_err());
    assert!(probe.check_manifest("no-such-plugin", false).is_err());
    assert!(probe.prepare_runtime("p\0bad", None, None).is_err());
    assert!(probe.chown_runtime("p\0bad", 65534, 65534).is_err());
    probe.cleanup_socket("p\0bad");
    assert!(probe.spawn("p\0bad", &cfg(true, false, false)).is_err());
    assert!(!probe.wait_ready("p\0bad", 0));
    probe.kill(-999999);
}
