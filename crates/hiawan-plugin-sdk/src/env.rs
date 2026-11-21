//! Окружение плагина, передаваемое steerd при запуске.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginEnv {
    pub ctl_sock: String,
    pub dns_sock: String,
    pub plugin_sock: String,
    pub plugin_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvError {
    Missing(&'static str),
}

impl std::fmt::Display for EnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnvError::Missing(k) => write!(f, "missing env {k}"),
        }
    }
}

impl std::error::Error for EnvError {}

fn get(name: &'static str) -> Result<String, EnvError> {
    std::env::var(name).map_err(|_| EnvError::Missing(name))
}

impl PluginEnv {
    pub fn from_env() -> Result<Self, EnvError> {
        Ok(PluginEnv {
            ctl_sock: get("HIAWAN_CTL_SOCK")?,
            dns_sock: get("HIAWAN_DNS_SOCK")?,
            plugin_sock: get("HIAWAN_PLUGIN_SOCK")?,
            plugin_name: get("HIAWAN_PLUGIN_NAME")?,
        })
    }

    /// Конфиг плагина в CWD: /run/hiawan/plugins/<name>/config.json
    pub fn config_path() -> PathBuf {
        PathBuf::from("config.json")
    }

    pub fn config_path_in(dir: &Path) -> PathBuf {
        dir.join("config.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static LOCK: Mutex<()> = Mutex::new(());

    fn with_env(vars: &[(&str, Option<&str>)], f: impl FnOnce()) {
        let _g = LOCK.lock().unwrap();
        let old: Vec<(String, Option<String>)> = vars
            .iter()
            .map(|(k, _)| (k.to_string(), std::env::var(k).ok()))
            .collect();
        for (k, v) in vars {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        f();
        for (k, v) in old {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }

    #[test]
    fn from_env_ok_and_missing() {
        with_env(
            &[
                ("HIAWAN_CTL_SOCK", Some("/run/hiawan/ctl.sock")),
                ("HIAWAN_DNS_SOCK", Some("/run/hiawan/dns.sock")),
                ("HIAWAN_PLUGIN_SOCK", Some("/run/hiawan/plugins/dnsd.sock")),
                ("HIAWAN_PLUGIN_NAME", Some("dnsd")),
            ],
            || {
                let e = PluginEnv::from_env().unwrap();
                assert_eq!(e.ctl_sock, "/run/hiawan/ctl.sock");
                assert_eq!(e.dns_sock, "/run/hiawan/dns.sock");
                assert_eq!(e.plugin_sock, "/run/hiawan/plugins/dnsd.sock");
                assert_eq!(e.plugin_name, "dnsd");
            },
        );
        with_env(&[("HIAWAN_CTL_SOCK", None)], || {
            let err = PluginEnv::from_env().unwrap_err();
            assert!(err.to_string().contains("HIAWAN_CTL_SOCK"));
        });
    }

    #[test]
    fn config_paths() {
        assert_eq!(PluginEnv::config_path(), PathBuf::from("config.json"));
        assert_eq!(
            PluginEnv::config_path_in(Path::new("/run/hiawan/plugins/dnsd")),
            PathBuf::from("/run/hiawan/plugins/dnsd/config.json")
        );
    }
}
