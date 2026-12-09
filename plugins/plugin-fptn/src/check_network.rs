//! Сетевая диагностика FPTN по шагам эталонного `fptn-client-rs --check`:
//! токен → логин → DNS resolve → DNS fetch → WS → assignment.
//! Не создаёт TUN и не меняет маршрутизацию. Ни токен, ни пароли не выводятся.

use crate::config::{ClientConfig, ServerInfo};
use crate::ctrl::Controller;
use crate::types::CensorshipStrategy;
use hiawan_plugin_sdk::json::{escape_json_string, JVal};
use std::time::Duration;

pub const DEFAULT_TIMEOUT_MS: u64 = 8000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCheckParams {
    pub token: String,
    pub sni: String,
    pub bypass_method: String,
    pub preferred_server: String,
    pub timeout_ms: u64,
    pub fwmark: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCheck {
    pub ok: bool,
    pub stage: &'static str,
    pub detail: String,
}

/// Внешние операции: в тестах подставляются заглушками, в бэкенде — реальные.
pub trait NetCheckDeps {
    #[allow(clippy::too_many_arguments)]
    fn login(
        &self,
        candidates: &[ServerInfo],
        sni: &str,
        username: &str,
        password: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> Result<(ServerInfo, String), String>;
    fn resolve(&self, host: &str) -> Option<String>;
    fn dns(
        &self,
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        timeout: Duration,
    ) -> Result<(String, String), String>;
    #[allow(clippy::too_many_arguments)]
    fn connect(
        &self,
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> Result<(String, String), String>;
}

fn failed(stage: &'static str, reason: impl Into<String>) -> NetCheck {
    NetCheck {
        ok: false,
        stage,
        detail: reason.into(),
    }
}

pub fn run<D: NetCheckDeps>(deps: &D, p: &NetCheckParams) -> NetCheck {
    let cfg = match ClientConfig::parse_token(&p.token) {
        Ok(c) => c,
        Err(_) => return failed("token", "не удалось разобрать токен"),
    };
    let preferred: Vec<String> = p
        .preferred_server
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let candidates = cfg.selected_servers(&preferred);
    if candidates.is_empty() {
        return failed("servers", "нет серверов, подходящих под preferred_server");
    }
    let sni = if p.sni.is_empty() {
        candidates[0].host.clone()
    } else {
        p.sni.clone()
    };
    let reality = CensorshipStrategy::from_bypass_method(&p.bypass_method).is_reality();
    let timeout = Duration::from_millis(p.timeout_ms.max(1));

    let (server, session) = match deps.login(
        &candidates,
        &sni,
        &cfg.username,
        &cfg.password,
        reality,
        timeout,
        p.fwmark,
    ) {
        Ok(v) => v,
        Err(e) => return failed("login", e),
    };
    if deps.resolve(&server.host).is_none() {
        return failed("dns_resolve", format!("имя не резолвится: {}", server.host));
    }
    let (dns4, dns6) = match deps.dns(&server.host, server.port, &sni, &session, reality, timeout) {
        Ok(v) => v,
        Err(e) => return failed("dns_fetch", e),
    };
    let (ipv4, ipv6) = match deps.connect(
        &server.host,
        server.port,
        &sni,
        &session,
        reality,
        timeout,
        p.fwmark,
    ) {
        Ok(v) => v,
        Err(e) => return failed("ws", e),
    };
    NetCheck {
        ok: true,
        stage: "done",
        detail: format!(
            "сервер {} ({}:{}), sni={}, reality={}, dns4={dns4}, dns6={dns6}, ipv4={ipv4}, ipv6={ipv6}",
            server.name, server.host, server.port, sni, reality
        ),
    }
}

/// Однострочный JSON для CLI и ctl-обвязки: секреты не попадают в вывод.
pub fn render_json(r: &NetCheck) -> String {
    format!(
        "{{\"ok\":{},\"stage\":{},\"detail\":{}}}",
        r.ok,
        escape_json_string(r.stage),
        escape_json_string(&r.detail)
    )
}

pub struct RealDeps;

impl NetCheckDeps for RealDeps {
    #[allow(clippy::too_many_arguments)]
    fn login(
        &self,
        candidates: &[ServerInfo],
        sni: &str,
        username: &str,
        password: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> Result<(ServerInfo, String), String> {
        crate::backend::login_race(
            candidates, sni, username, password, reality, timeout, fwmark,
        )
    }

    fn resolve(&self, host: &str) -> Option<String> {
        crate::net::resolve_domain(host)
    }

    fn dns(
        &self,
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        timeout: Duration,
    ) -> Result<(String, String), String> {
        Controller::fetch_dns(host, port, sni, token, reality, timeout).map_err(|e| e.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    fn connect(
        &self,
        host: &str,
        port: u16,
        sni: &str,
        token: &str,
        reality: bool,
        timeout: Duration,
        fwmark: u32,
    ) -> Result<(String, String), String> {
        let mut ctrl = Controller::new_with_mark(host, port, sni, token, reality, fwmark);
        ctrl.connect_ws(None, None, timeout)
            .map_err(|e| e.to_string())?;
        let a = ctrl.assigned().ok_or("нет IP assignment")?;
        Ok((a.ipv4.to_string(), a.ipv6.to_string()))
    }
}

pub fn run_real(p: &NetCheckParams) -> NetCheck {
    run(&RealDeps, p)
}

/// Параметры `fptn.check` из JSON-RPC; токен не логируется.
pub fn params_from_json(params: &JVal, token: &str) -> NetCheckParams {
    let get = |key: &str| {
        params
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let number =
        |key: &str, default: u64| params.get(key).and_then(|v| v.as_u64()).unwrap_or(default);
    let bypass = get("bypass_method");
    NetCheckParams {
        token: token.to_string(),
        sni: get("sni"),
        bypass_method: if bypass.is_empty() {
            "obfuscation".to_string()
        } else {
            bypass
        },
        preferred_server: get("preferred_server"),
        timeout_ms: number("timeout_ms", DEFAULT_TIMEOUT_MS),
        fwmark: number("fwmark", 0) as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    fn token() -> String {
        format!(
            "fptn:{}",
            STANDARD.encode(
                r#"{"version":1,"username":"u","password":"secret","servers":[{"name":"A","host":"a.example","port":443}]}"#
            )
        )
    }

    struct Fake {
        fail: &'static str,
    }

    impl NetCheckDeps for Fake {
        #[allow(clippy::too_many_arguments)]
        fn login(
            &self,
            _: &[ServerInfo],
            _: &str,
            _: &str,
            _: &str,
            _: bool,
            _: Duration,
            _: u32,
        ) -> Result<(ServerInfo, String), String> {
            if self.fail == "login" {
                return Err("логин не удался".into());
            }
            Ok((
                ServerInfo {
                    name: "A".into(),
                    host: "a.example".into(),
                    port: 443,
                    ..ServerInfo::default()
                },
                "session".into(),
            ))
        }
        fn resolve(&self, _: &str) -> Option<String> {
            (self.fail != "dns_resolve").then(|| "1.2.3.4".into())
        }
        fn dns(
            &self,
            _: &str,
            _: u16,
            _: &str,
            _: &str,
            _: bool,
            _: Duration,
        ) -> Result<(String, String), String> {
            if self.fail == "dns_fetch" {
                return Err("dns fetch error".into());
            }
            Ok(("1.1.1.1".into(), "::1".into()))
        }
        #[allow(clippy::too_many_arguments)]
        fn connect(
            &self,
            _: &str,
            _: u16,
            _: &str,
            _: &str,
            _: bool,
            _: Duration,
            _: u32,
        ) -> Result<(String, String), String> {
            if self.fail == "ws" {
                return Err("ws error".into());
            }
            Ok(("10.0.0.2".into(), "fd00::2".into()))
        }
    }

    fn params() -> NetCheckParams {
        NetCheckParams {
            token: token(),
            sni: String::new(),
            bypass_method: "obfuscation".into(),
            preferred_server: String::new(),
            timeout_ms: 1000,
            fwmark: 0,
        }
    }

    #[test]
    fn success_reports_all_stages() {
        let r = run(&Fake { fail: "" }, &params());
        assert!(r.ok);
        assert_eq!(r.stage, "done");
        assert!(r.detail.contains("a.example"));
        assert!(!r.detail.contains("secret"));
    }

    #[test]
    fn reports_each_failed_stage_without_secrets() {
        for (stage, expected) in [
            ("login", "login"),
            ("dns_resolve", "dns_resolve"),
            ("dns_fetch", "dns_fetch"),
            ("ws", "ws"),
        ] {
            let r = run(&Fake { fail: stage }, &params());
            assert!(!r.ok);
            assert_eq!(r.stage, expected);
            assert!(!format!("{r:?}").contains("secret"));
        }
    }

    #[test]
    fn bad_token_and_empty_candidates() {
        let mut p = params();
        p.token = "fptn:!!!".into();
        assert_eq!(run(&Fake { fail: "" }, &p).stage, "token");
        let mut p = params();
        p.preferred_server = "missing".into();
        assert_eq!(run(&Fake { fail: "" }, &p).stage, "servers");
    }

    #[test]
    fn real_deps_fail_fast_on_unreachable_peer() {
        // Покрываем реальные методы без сети: пустые кандидаты и закрытый порт.
        let d = RealDeps;
        assert!(d
            .login(&[], "x", "u", "p", false, Duration::from_millis(1), 0)
            .is_err());
        assert_eq!(d.resolve(""), None);
        assert!(d
            .dns("127.0.0.1", 1, "x", "t", false, Duration::from_millis(50))
            .is_err());
        assert!(d
            .connect(
                "127.0.0.1",
                1,
                "x",
                "t",
                false,
                Duration::from_millis(50),
                0
            )
            .is_err());
    }
}

#[test]
fn rpc_params_have_reference_defaults() {
    use hiawan_plugin_sdk::json;
    let p = params_from_json(&json::parse("{}").unwrap(), "token");
    assert_eq!(p.bypass_method, "obfuscation");
    assert_eq!(p.timeout_ms, DEFAULT_TIMEOUT_MS);
    assert_eq!(p.fwmark, 0);
    let p = params_from_json(
        &json::parse(r#"{"sni":"x","timeout_ms":50,"fwmark":2}"#).unwrap(),
        "token",
    );
    assert_eq!(p.sni, "x");
    assert_eq!(p.timeout_ms, 50);
    assert_eq!(p.fwmark, 2);
}

#[test]
fn check_result_is_escaped_json() {
    let r = NetCheck {
        ok: false,
        stage: "ws",
        detail: "ошибка \"connect\"".to_string(),
    };
    let text = render_json(&r);
    assert!(text.starts_with("{\"ok\":false,"), "{text}");
    assert!(text.contains("\"stage\":\"ws\""), "{text}");
    assert!(text.contains("\\\"connect\\\""), "{text}");
}
