//! Разбор аргументов демона MASQUE: чистая функция + тонкий `run()`.

use crate::config::MasqueConfig;

/// Действие демона из командной строки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Справка.
    Help,
    /// Проба точки без TUN: рукопожатие + CONNECT + ICMP-эхо.
    Probe {
        config: String,
        timeout_sec: u64,
        /// Переопределение SO_MARK (0 — без CAP_NET_ADMIN, только для тестов).
        fwmark: Option<u32>,
    },
    /// Туннель с TUN-устройством.
    Run { config: String, fwmark: Option<u32> },
    /// Полный стек на loopback без Cloudflare (диагностика).
    SelfTest,
    /// Неизвестная опция/команда.
    Invalid(String),
}

/// Разбор аргументов без первого имени программы.
/// `probe|run` требуют `--config <path>`; `--timeout` — только у probe.
pub fn parse_args(args: &[String]) -> Action {
    let mut config: Option<String> = None;
    let mut timeout: Option<u64> = None;
    let mut fwmark: Option<u32> = None;
    let mut action: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--help" | "-h" => return Action::Help,
            "--config" => {
                i += 1;
                match args.get(i) {
                    Some(p) => config = Some(p.clone()),
                    None => return Action::Invalid("--config требует путь".into()),
                }
            }
            "--timeout" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse().ok()) {
                    Some(t) => timeout = Some(t),
                    None => return Action::Invalid("--timeout требует секунды".into()),
                }
            }
            "--fwmark" => {
                i += 1;
                match args.get(i).and_then(|v| v.parse().ok()) {
                    Some(m) => fwmark = Some(m),
                    None => return Action::Invalid("--fwmark требует число".into()),
                }
            }
            "self-test" if action.is_none() => return Action::SelfTest,
            "probe" | "run" if action.is_none() => action = Some(a.to_string()),
            other => return Action::Invalid(other.to_string()),
        }
        i += 1;
    }
    let Some(action) = action else {
        return Action::Invalid("нужна команда probe|run".into());
    };
    let Some(config) = config else {
        return Action::Invalid("нужен --config <masque.json>".into());
    };
    match action.as_str() {
        "probe" => Action::Probe {
            config,
            timeout_sec: timeout.unwrap_or(10),
            fwmark,
        },
        _ => Action::Run { config, fwmark },
    }
}

/// Загрузка конфига профиля MASQUE (0600): базовые поля + переопределения CLI.
pub fn load_config(path: &str) -> Result<MasqueConfig, String> {
    let text = std::fs::read_to_string(path).map_err(|_| format!("нет конфига {path}"))?;
    let c: MasqueConfig = serde_json::from_str(&text).map_err(|e| format!("конфиг {path}: {e}"))?;
    if c.host.is_empty() || c.client_key_b64.is_empty() || c.server_spki_b64.is_empty() {
        return Err("в конфиге нет host/ключей".into());
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn args_full_shape() {
        let a = parse_args(&[
            s("probe"),
            s("--config"),
            s("/etc/hiawan/warp-masque.json"),
            s("--timeout"),
            s("5"),
        ]);
        assert_eq!(
            a,
            Action::Probe {
                config: "/etc/hiawan/warp-masque.json".into(),
                timeout_sec: 5,
                fwmark: None,
            }
        );
        assert_eq!(
            parse_args(&[s("run"), s("--config"), s("/m.json")]),
            Action::Run {
                config: "/m.json".into(),
                fwmark: None,
            }
        );
        assert_eq!(
            parse_args(&[
                s("probe"),
                s("--config"),
                s("/m.json"),
                s("--fwmark"),
                s("0")
            ]),
            Action::Probe {
                config: "/m.json".into(),
                timeout_sec: 10,
                fwmark: Some(0),
            }
        );
        // timeout по умолчанию у probe.
        assert!(matches!(
            parse_args(&[s("probe"), s("--config"), s("/m.json")]),
            Action::Probe {
                timeout_sec: 10,
                ..
            }
        ));
    }

    #[test]
    fn args_reject_incomplete() {
        assert_eq!(
            parse_args(&[]),
            Action::Invalid("нужна команда probe|run".into())
        );
        assert_eq!(
            parse_args(&[s("probe")]),
            Action::Invalid("нужен --config <masque.json>".into())
        );
        assert_eq!(
            parse_args(&[s("probe"), s("--config")]),
            Action::Invalid("--config требует путь".into())
        );
        assert_eq!(
            parse_args(&[s("run"), s("--timeout")]),
            Action::Invalid("--timeout требует секунды".into())
        );
        assert_eq!(
            parse_args(&[s("run"), s("--config"), s("/m"), s("--fwmark"), s("x")]),
            Action::Invalid("--fwmark требует число".into())
        );
        assert_eq!(parse_args(&[s("wat")]), Action::Invalid("wat".into()));
        assert_eq!(parse_args(&[s("self-test")]), Action::SelfTest);
        assert_eq!(parse_args(&[s("--help")]), Action::Help);
        assert_eq!(parse_args(&[s("-h")]), Action::Help);
        // Вторая команда не заменяет первую.
        assert!(matches!(
            parse_args(&[s("run"), s("probe"), s("--config"), s("m")]),
            Action::Invalid(w) if w == "probe"
        ));
    }

    #[test]
    fn load_config_validates_and_reads() {
        let dir = std::env::temp_dir().join("hiawan-masque-cli-test");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("ok.json");
        let mut c = MasqueConfig {
            host: "162.159.198.1".into(),
            client_key_b64: "k".into(),
            server_spki_b64: "s".into(),
            ipv4: "172.16.0.2".into(),
            ..MasqueConfig::default()
        };
        std::fs::write(&p, serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(load_config(p.to_str().unwrap()).unwrap(), c);
        // Пустой host — ошибка.
        c.host.clear();
        std::fs::write(&p, serde_json::to_string(&c).unwrap()).unwrap();
        assert!(load_config(p.to_str().unwrap())
            .unwrap_err()
            .contains("нет host"));
        assert!(load_config("/no/such/masque.json").is_err());
        std::fs::write(dir.join("bad.json"), "not json").unwrap();
        assert!(load_config(dir.join("bad.json").to_str().unwrap()).is_err());
    }
}
