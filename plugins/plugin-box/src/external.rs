//! Тяжёлый срез `plugin-box`: тонкий враппер над xray/sing-box.
//! Конвертирует профиль из JSON в конфиг внешнего движка, пишет его `0600`,
//! запускает процесс и следит за его жизненным циклом (§10.1 ТЗ).

use crate::config::{parse_config, EngineKind, ExternalFormat};
use crate::engine::{BoxEngine, BoxStartParams, BoxStartResult, BoxStatus};
use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::string::String;
use std::vec::Vec;

pub trait ChildHandle: Send {
    fn try_wait(&mut self) -> Result<Option<i32>, String>;
    fn kill(&mut self) -> Result<(), String>;
}

pub trait Runner: Send {
    fn spawn(&self, bin: &str, args: &[&str]) -> Result<Box<dyn ChildHandle>, String>;
}

struct SystemRunner;

impl Runner for SystemRunner {
    fn spawn(&self, bin: &str, args: &[&str]) -> Result<Box<dyn ChildHandle>, String> {
        let child = match std::process::Command::new(bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return Err(format!("{bin}: {e}")),
        };
        Ok(Box::new(child))
    }
}

impl ChildHandle for std::process::Child {
    fn try_wait(&mut self) -> Result<Option<i32>, String> {
        match std::process::Child::try_wait(self) {
            Ok(Some(status)) => Ok(Some(status.code().unwrap_or(-1))),
            Ok(None) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn kill(&mut self) -> Result<(), String> {
        match std::process::Child::kill(self) {
            Ok(()) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

pub struct ExternalEngine {
    runner: Box<dyn Runner>,
    state: String,
    child: Option<Box<dyn ChildHandle>>,
    fwmark: u32,
}

impl Default for ExternalEngine {
    fn default() -> Self {
        ExternalEngine::new(Box::new(SystemRunner))
    }
}

impl ExternalEngine {
    pub fn new(runner: Box<dyn Runner>) -> Self {
        ExternalEngine {
            runner,
            state: "down".into(),
            child: None,
            fwmark: 0,
        }
    }
}

impl BoxEngine for ExternalEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::External
    }

    fn start(&mut self, params: &BoxStartParams) -> Result<BoxStartResult, String> {
        let cfg = parse_config(&params.profile)?;
        if cfg.engine != EngineKind::External {
            return Err("external engine requires engine=external".to_string());
        }
        let target = Path::new(&params.config_path);
        let parent = target.parent().unwrap_or(Path::new("/"));
        if let Err(e) = fs::create_dir_all(parent) {
            return Err(format!("mkdir {}: {e}", parent.display()));
        }
        let tmp = target.with_extension("json.tmp");
        match fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(mut f) => {
                if let Err(e) = std::io::Write::write_all(&mut f, cfg.render_external().as_bytes())
                {
                    return Err(format!("write {}: {e}", tmp.display()));
                }
            }
            Err(e) => return Err(format!("open {}: {e}", tmp.display())),
        }
        if let Err(e) = fs::rename(&tmp, target) {
            return Err(format!("rename: {e}"));
        }
        let args: Vec<&str> = match cfg.external_format {
            ExternalFormat::Xray => vec!["-c", &params.config_path],
            ExternalFormat::SingBox => vec!["run", "-c", &params.config_path],
        };
        self.child = Some(self.runner.spawn(&cfg.external_bin, &args)?);
        self.state = "running".into();
        self.fwmark = cfg.fwmark;
        Ok(BoxStartResult {
            tun: String::new(),
            proxy: None,
            ipv4: None,
            ipv6: None,
            fwmark: cfg.fwmark,
        })
    }

    fn stop(&mut self) -> Result<bool, String> {
        if let Some(mut child) = self.child.take() {
            child.kill()?;
        }
        self.state = "down".into();
        Ok(true)
    }

    fn status(&self) -> BoxStatus {
        BoxStatus {
            state: self.state.clone(),
            proxy: None,
            fwmark: self.fwmark,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    type SpawnCalls = Arc<Mutex<Vec<(String, Vec<String>)>>>;

    #[derive(Default)]
    struct FakeHandle {
        killed: Arc<Mutex<bool>>,
    }
    impl ChildHandle for FakeHandle {
        fn try_wait(&mut self) -> Result<Option<i32>, String> {
            Ok(None)
        }
        fn kill(&mut self) -> Result<(), String> {
            *self.killed.lock().unwrap() = true;
            Ok(())
        }
    }

    struct FakeRunner {
        calls: SpawnCalls,
        killed: Arc<Mutex<bool>>,
        fail: bool,
    }
    impl Runner for FakeRunner {
        fn spawn(&self, bin: &str, args: &[&str]) -> Result<Box<dyn ChildHandle>, String> {
            if self.fail {
                return Err("spawn failed".to_string());
            }
            self.calls.lock().unwrap().push((
                bin.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            ));
            Ok(Box::new(FakeHandle {
                killed: Arc::clone(&self.killed),
            }))
        }
    }

    fn profile() -> String {
        r#"{"engine":"external","external_format":"xray","outbound_kind":"vless",
            "server":"example.org","port":443,"credential":"secret",
            "external_bin":"/usr/bin/xray","fwmark":65536}"#
            .to_string()
    }

    #[test]
    fn system_error_paths_are_exercised() {
        let runner = SystemRunner;
        assert!(runner.spawn("/no/such/hiawan-box-engine", &[]).is_err());

        let mut child = runner.spawn("/bin/true", &[]).unwrap();
        for _ in 0..100 {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(child.try_wait().unwrap().is_some());
        // `Child::kill` на уже завершённом потомке может вернуть Ok — важно только,
        // что обёртка не паникует и не подменяет ошибку.
        let _ = child.kill();

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("hiawan-box-err-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("cfgdir");
        fs::create_dir_all(&target).unwrap();
        let mut engine = ExternalEngine::default();
        let params = BoxStartParams {
            profile: profile(),
            outbound_kind: "vless".into(),
            fwmark: 1,
            config_path: target.to_string_lossy().into_owned(),
        };
        assert!(engine.start(&params).is_err());

        let params = BoxStartParams {
            profile: profile(),
            outbound_kind: "vless".into(),
            fwmark: 1,
            config_path: "/proc/1/no-such-dir/config.json".into(),
        };
        assert!(engine.start(&params).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn system_runner_and_defaults_are_exercised() {
        let runner = SystemRunner;
        let mut child = runner.spawn("/bin/sleep", &["1"]).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();

        let mut fake = FakeHandle {
            killed: Arc::new(Mutex::new(false)),
        };
        assert!(fake.try_wait().unwrap().is_none());

        let engine = ExternalEngine::default();
        assert_eq!(engine.kind(), EngineKind::External);
        assert_eq!(engine.status().state, "down");
        let created = ExternalEngine::new(Box::new(SystemRunner));
        assert_eq!(created.status().fwmark, 0);

        let mut bad = ExternalEngine::default();
        let params = BoxStartParams {
            profile: profile(),
            outbound_kind: "vless".into(),
            fwmark: 1,
            config_path: "/dev/null/config.json".into(),
        };
        assert!(bad.start(&params).is_err());
    }

    #[test]
    fn external_engine_spawns_and_stops() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let killed = Arc::new(Mutex::new(false));
        let runner = FakeRunner {
            calls: Arc::clone(&calls),
            killed: Arc::clone(&killed),
            fail: false,
        };
        let mut engine = ExternalEngine::new(Box::new(runner));
        assert_eq!(engine.kind(), EngineKind::External);
        let dir = std::env::temp_dir().join(format!("hiawan-box-ext-{}", std::process::id()));
        let cfg_path = dir.join("config.json").to_string_lossy().into_owned();
        let params = BoxStartParams {
            profile: profile(),
            outbound_kind: "vless".into(),
            fwmark: 65536,
            config_path: cfg_path.clone(),
        };
        assert_eq!(engine.start(&params).unwrap().fwmark, 65536);
        assert_eq!(engine.status().state, "running");
        let saved = fs::read_to_string(&cfg_path).unwrap();
        assert!(saved.contains("65536"));
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "/usr/bin/xray");
        assert_eq!(recorded[0].1, vec!["-c".to_string(), cfg_path.clone()]);
        drop(recorded);
        assert!(engine.stop().unwrap());
        assert!(*killed.lock().unwrap());
        let _ = fs::remove_dir_all(&dir);

        let bad_runner = FakeRunner {
            calls: Arc::new(Mutex::new(Vec::new())),
            killed: Arc::new(Mutex::new(false)),
            fail: true,
        };
        let mut bad_engine = ExternalEngine::new(Box::new(bad_runner));
        let params = BoxStartParams {
            profile: profile(),
            outbound_kind: "vless".into(),
            fwmark: 1,
            config_path: cfg_path.clone(),
        };
        assert!(bad_engine.start(&params).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}
