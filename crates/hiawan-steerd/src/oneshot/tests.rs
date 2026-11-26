//! Тесты one-shot конфигуратора AWG: решения, запись конфига, запуск без слота.

use super::*;
use crate::supervisor::SupervisorConfig;
use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PEER: &str = "gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=";

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("hiawan-oneshot-{tag}-{nanos}"));
    fs::create_dir_all(&p).unwrap();
    p
}

fn cfg(allow_unsigned: bool) -> SupervisorConfig {
    SupervisorConfig {
        spec_path: "/etc/hiawan/spec.json".to_string(),
        ctl_socket: "/run/hiawan/ctl.sock".to_string(),
        dns_socket: "/run/hiawan/dns.sock".to_string(),
        allow_unsigned_plugins: allow_unsigned,
        require_manifests: false,
        require_manifest_signatures: false,
    }
}

fn awg_config(iface: &str, jc: u32) -> AwgPluginConfig {
    AwgPluginConfig {
        output_name: "awg".to_string(),
        iface: iface.to_string(),
        driver: "amneziawg".to_string(),
        private_key: KEY.to_string(),
        peer_public_key: PEER.to_string(),
        endpoint: "example.org:51820".to_string(),
        address: vec!["10.7.0.2/32".to_string()],
        allowed_ips: vec!["0.0.0.0/0".to_string()],
        dns: vec!["1.1.1.1".to_string()],
        mtu: 1280,
        listen_port: None,
        fwmark: None,
        table: None,
        persistent_keepalive: None,
        jc: Some(jc),
        jmin: None,
        jmax: None,
        s1: None,
        s2: None,
        h1: None,
        h2: None,
        h3: None,
        h4: None,
    }
}

#[derive(Default)]
struct MockExecutor {
    results: RefCell<Vec<Result<String, String>>>,
    calls: RefCell<Vec<String>>,
}

impl MockExecutor {
    fn ok() -> Self {
        MockExecutor {
            results: RefCell::new(vec![Ok("exit 0".to_string())]),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn fail() -> Self {
        MockExecutor {
            results: RefCell::new(vec![Err("exit 1".to_string())]),
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl OneShotExecutor for MockExecutor {
    fn spawn_and_wait(&self, name: &str, _cfg: &SupervisorConfig) -> Result<String, String> {
        self.calls.borrow_mut().push(name.to_string());
        self.results.borrow_mut().remove(0)
    }
}

#[test]
fn awg_actions_cover_all_transitions() {
    assert!(awg_actions(None, None).is_empty());
    let a = awg_config("awg0", 4);
    assert_eq!(
        awg_actions(None, Some(&a)),
        vec![AwgBootstrap::Up(Box::new(a.clone()))]
    );
    assert!(awg_actions(Some(&a), Some(&a)).is_empty());
    let changed = awg_config("awg0", 5);
    assert_eq!(
        awg_actions(Some(&a), Some(&changed)),
        vec![AwgBootstrap::Up(Box::new(changed.clone()))]
    );
    let renamed = awg_config("awg1", 4);
    assert_eq!(
        awg_actions(Some(&a), Some(&renamed)),
        vec![
            AwgBootstrap::Down("awg0".to_string()),
            AwgBootstrap::Up(Box::new(renamed))
        ]
    );
    assert_eq!(
        awg_actions(Some(&a), None),
        vec![AwgBootstrap::Down("awg0".to_string())]
    );
    assert_eq!(AwgBootstrap::Up(Box::new(a)).label(), "up");
    assert_eq!(AwgBootstrap::Down("awg0".into()).label(), "down");
}

#[test]
fn verify_one_shot_in_rules() {
    let dir = tmpdir("verify");
    let exec = dir.join("plugin-awg");
    let sig = dir.join("plugin-awg.minisig");
    fs::write(&exec, "binary").unwrap();
    assert!(verify_one_shot_in(&exec, &sig, true).is_ok());
    let err = verify_one_shot_in(&exec, &sig, false).unwrap_err();
    assert!(err.contains("unsigned"), "{err}");
    fs::write(&sig, "not a minisign file").unwrap();
    assert!(verify_one_shot_in(&exec, &sig, true).is_err());
    let missing_exec = dir.join("missing");
    assert!(verify_one_shot_in(&missing_exec, &sig, true)
        .unwrap_err()
        .contains("open exec"));
}

#[test]
fn run_bootstrap_writes_0600_config_and_starts_once() {
    let dir = tmpdir("bootstrap");
    let executor = MockExecutor::ok();
    let mut logs = Vec::new();
    let up = AwgBootstrap::Up(Box::new(awg_config("awg0", 4)));
    assert!(run_bootstrap(&dir, &up, &cfg(true), &executor, &mut |m| {
        logs.push(m.to_string())
    }));
    let config = dir.join("awg").join("config.json");
    let mode = fs::metadata(&config).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let text = fs::read_to_string(&config).unwrap();
    assert!(text.contains(KEY));
    assert_eq!(
        executor.calls.borrow().as_slice(),
        &[ONE_SHOT_PLUGIN.to_string()]
    );
    assert!(logs.iter().any(|m| m.contains("one-shot up (exit 0)")));

    let executor = MockExecutor::ok();
    let down = AwgBootstrap::Down("awg0".to_string());
    assert!(run_bootstrap(
        &dir,
        &down,
        &cfg(true),
        &executor,
        &mut |m| logs.push(m.to_string())
    ));
    let text = fs::read_to_string(&config).unwrap();
    assert_eq!(text, r#"{"down":"awg0"}"#);
    assert!(logs.iter().any(|m| m.contains("one-shot down (exit 0)")));
}

#[test]
fn run_bootstrap_reports_config_and_executor_errors() {
    let blocker = tmpdir("blocker").join("not-a-dir");
    fs::write(&blocker, "x").unwrap();
    let executor = MockExecutor::ok();
    let mut logs = Vec::new();
    let up = AwgBootstrap::Up(Box::new(awg_config("awg0", 4)));
    assert!(!run_bootstrap(
        &blocker,
        &up,
        &cfg(true),
        &executor,
        &mut |m| logs.push(m.to_string())
    ));
    assert!(logs.iter().any(|m| m.contains("config.json")));
    assert!(executor.calls.borrow().is_empty());

    let dir = tmpdir("execerr");
    let executor = MockExecutor::fail();
    let mut logs = Vec::new();
    assert!(!run_bootstrap(
        &dir,
        &AwgBootstrap::Down("awg0".into()),
        &cfg(true),
        &executor,
        &mut |m| logs.push(m.to_string())
    ));
    assert!(logs.iter().any(|m| m.contains("one-shot down: exit 1")));
    assert_eq!(executor.calls.borrow().len(), 1);
}

#[test]
fn system_executor_requires_manifest_when_enabled() {
    let mut c = cfg(true);
    c.require_manifests = true;
    let err = SystemOneShotExecutor
        .spawn_and_wait(ONE_SHOT_PLUGIN, &c)
        .unwrap_err();
    assert!(err.contains("manifest"), "{err}");
}

#[test]
fn system_executor_runs_without_resident_state() {
    // В тестовой среде бинарника может не быть: spawn завершится кодом 127
    // или вернёт Err. В обоих случаях функция не паникует и не требует root.
    let executor = SystemOneShotExecutor;
    let _ = executor.spawn_and_wait(ONE_SHOT_PLUGIN, &cfg(true));
}
