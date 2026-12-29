//! Конфиг короткоживущего конфигуратора `plugin-awg`.
//!
//! Вынесен из `plugins.rs`: все поля AWG 3.x должны дойти до
//! `/run/hiawan/plugins/awg/config.json` (0600) без потерь — иначе importer
//! сохранит `I1`/`HeaderProtectionKey` в спеке, но плагин их не увидит.

use alloc::{format, string::String, vec::Vec};
use hiawan_core::model::{Output, OutputKind, Spec};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AwgPluginConfig {
    #[serde(skip_serializing)]
    pub output_name: String,
    pub iface: String,
    pub driver: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub address: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fwmark: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jc: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jmin: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jmax: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s1: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s2: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s4: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub i5: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_protection_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_padding_addition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rekey_after_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rekey_timeout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reject_after_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keepalive_timeout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_handshake_attempts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub random_trailers: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_cookies: Option<String>,
}

fn is_awg(output: &Output) -> bool {
    output.kind == OutputKind::Plugin && output.plugin.as_deref() == Some("awg")
}

/// Извлечь единственный awg-output в конфиг конфигуратора.
pub fn extract_awg_config(spec: &Spec) -> Option<AwgPluginConfig> {
    let (name, output) = spec.outputs.iter().find(|(_, o)| is_awg(o))?;
    Some(AwgPluginConfig {
        output_name: name.clone(),
        iface: output.iface.clone().unwrap_or_default(),
        driver: output.driver.clone().unwrap_or_default(),
        private_key: output.private_key.clone().unwrap_or_default(),
        peer_public_key: output.peer_public_key.clone().unwrap_or_default(),
        endpoint: output.endpoint.clone().unwrap_or_default(),
        address: output.address.clone(),
        allowed_ips: output.allowed_ips.clone(),
        dns: output.dns.clone(),
        mtu: output.mtu.unwrap_or(1280),
        listen_port: output.listen_port,
        fwmark: output.fwmark,
        table: output.table,
        persistent_keepalive: output.persistent_keepalive.clone(),
        jc: output.jc,
        jmin: output.jmin,
        jmax: output.jmax,
        s1: output.s1,
        s2: output.s2,
        s3: output.s3,
        s4: output.s4,
        h1: output.h1.clone(),
        h2: output.h2.clone(),
        h3: output.h3.clone(),
        h4: output.h4.clone(),
        i1: output.i1.clone(),
        i2: output.i2.clone(),
        i3: output.i3.clone(),
        i4: output.i4.clone(),
        i5: output.i5.clone(),
        header_protection_key: output.header_protection_key.clone(),
        content_padding_addition: output.content_padding_addition.clone(),
        rekey_after_time: output.rekey_after_time.clone(),
        rekey_timeout: output.rekey_timeout.clone(),
        reject_after_time: output.reject_after_time.clone(),
        keepalive_timeout: output.keepalive_timeout.clone(),
        max_handshake_attempts: output.max_handshake_attempts.clone(),
        random_trailers: output.random_trailers.clone(),
        disable_cookies: output.disable_cookies.clone(),
    })
}

/// Убрать из spec.json AWG-output'ы, правила на них и `plugins.allow` awg.
/// Иначе после удаления плагина apply падает на отсутствующем манифесте, а
/// Host List продолжает показывать маршрут на несуществующий выход.
pub fn disable_awg_routing(spec_text: &str) -> Result<String, String> {
    let mut spec: serde_json::Value =
        serde_json::from_str(spec_text).map_err(|e| format!("spec: {e}"))?;
    let obj = spec
        .as_object_mut()
        .ok_or_else(|| "spec: не объект".to_string())?;
    let mut names: Vec<String> = Vec::new();
    if let Some(outputs) = obj
        .get_mut("outputs")
        .and_then(serde_json::Value::as_object_mut)
    {
        names = outputs
            .iter()
            .filter(|(_, o)| o.get("plugin").and_then(serde_json::Value::as_str) == Some("awg"))
            .map(|(n, _)| n.clone())
            .collect();
        outputs.retain(|_, o| o.get("plugin").and_then(serde_json::Value::as_str) != Some("awg"));
    }
    if let Some(rules) = obj
        .get_mut("rules")
        .and_then(serde_json::Value::as_array_mut)
    {
        rules.retain(|r| {
            r.get("out")
                .and_then(serde_json::Value::as_str)
                .is_none_or(|out| out != "awg" && !names.iter().any(|n| n == out))
        });
    }
    if let Some(allow) = obj
        .get_mut("plugins")
        .and_then(|p| p.get_mut("allow"))
        .and_then(serde_json::Value::as_array_mut)
    {
        allow.retain(|v| v.as_str() != Some("awg"));
    }
    serde_json::to_string(&spec).map_err(|e| format!("spec: {e}"))
}

/// fw4-зона туннеля AWG. Без неё LAN→awg0 упирается в `fw4 forward policy
/// drop`, а без masquerade пир видит чужой LAN source вместо адреса туннеля
/// (та же причина, что чинили для tun-fptn0 и hiawan-masque0).
pub const FW4_ZONE: &str = "hiawan_awg";

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_string()).collect()
}

/// Команды uci/fw4 для зоны AWG: создать (enabled) или удалить секции.
pub fn firewall_commands(iface: &str, enabled: bool) -> Vec<Vec<String>> {
    if iface.is_empty() {
        return Vec::new();
    }
    let z = FW4_ZONE;
    let mut out: Vec<Vec<String>> = Vec::new();
    if enabled {
        out.push(argv(&["uci", "set", &format!("firewall.{z}=zone")]));
        out.push(argv(&["uci", "set", &format!("firewall.{z}.name={z}")]));
        out.push(argv(&[
            "uci",
            "set",
            &format!("firewall.{z}.device={iface}"),
        ]));
        for pol in ["input", "output", "forward"] {
            out.push(argv(&["uci", "set", &format!("firewall.{z}.{pol}=ACCEPT")]));
        }
        out.push(argv(&["uci", "set", &format!("firewall.{z}.masq=1")]));
        out.push(argv(&["uci", "set", &format!("firewall.{z}.mtu_fix=1")]));
        out.push(argv(&[
            "uci",
            "set",
            &format!("firewall.{z}_fwd_lan=forwarding"),
        ]));
        out.push(argv(&[
            "uci",
            "set",
            &format!("firewall.{z}_fwd_lan.src=lan"),
        ]));
        out.push(argv(&[
            "uci",
            "set",
            &format!("firewall.{z}_fwd_lan.dest={z}"),
        ]));
        out.push(argv(&[
            "uci",
            "set",
            &format!("firewall.{z}_fwd_out=forwarding"),
        ]));
        out.push(argv(&[
            "uci",
            "set",
            &format!("firewall.{z}_fwd_out.src={z}"),
        ]));
        out.push(argv(&[
            "uci",
            "set",
            &format!("firewall.{z}_fwd_out.dest=lan"),
        ]));
    } else {
        for sec in [z, &format!("{z}_fwd_lan"), &format!("{z}_fwd_out")] {
            out.push(argv(&["uci", "-q", "delete", &format!("firewall.{sec}")]));
        }
    }
    out.push(argv(&["uci", "commit", "firewall"]));
    out.push(argv(&["fw4", "reload"]));
    out
}

/// Выполнить команды зоны; ошибки только логируются, вызывающий решает,
/// считать ли операцию успешной по состоянию интерфейса.
#[cfg(any(test, feature = "std-io"))]
pub fn sync_firewall_zone(iface: &str, enabled: bool, log: &mut dyn FnMut(&str)) -> bool {
    if iface.is_empty() {
        return true;
    }
    // Повторный apply/up не должен каждый раз делать `fw4 reload` (на
    // mipsel это ~15 с): если зона уже указывает на этот интерфейс (или её
    // нет при down), состояние уже соответствует желаемому.
    let current = std::process::Command::new("uci")
        .args(["-q", "get", &format!("firewall.{FW4_ZONE}.device")])
        .output();
    let present = current
        .as_ref()
        .is_ok_and(|out| out.status.success() && !out.stdout.is_empty());
    let same_device = current.as_ref().is_ok_and(|out| {
        out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == iface
    });
    if (enabled && same_device) || (!enabled && !present) {
        return true;
    }
    let mut ok = true;
    for cmd in firewall_commands(iface, enabled) {
        let Some((prog, args)) = cmd.split_first() else {
            continue;
        };
        match std::process::Command::new(prog).args(args).output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                ok = false;
                log(&format!("{}: exit {}", cmd.join(" "), out.status));
            }
            Err(e) => {
                ok = false;
                log(&format!("{}: {e}", cmd.join(" ")));
            }
        }
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_commands_create_awg_zone_with_nat() {
        let cmds = firewall_commands("awg0", true);
        let flat: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert!(flat.iter().any(|c| c == "uci set firewall.hiawan_awg=zone"));
        assert!(flat
            .iter()
            .any(|c| c == "uci set firewall.hiawan_awg.device=awg0"));
        assert!(flat
            .iter()
            .any(|c| c == "uci set firewall.hiawan_awg.masq=1"));
        assert!(flat
            .iter()
            .any(|c| c.contains("hiawan_awg_fwd_lan.src=lan")));
        assert!(flat
            .iter()
            .any(|c| c.contains("hiawan_awg_fwd_out.dest=lan")));
        assert!(flat.iter().any(|c| c == "uci commit firewall"));
        assert!(flat.iter().any(|c| c == "fw4 reload"));
    }

    #[test]
    fn firewall_commands_delete_zone_and_skip_empty_iface() {
        let cmds = firewall_commands("awg1", false);
        let flat: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert!(flat
            .iter()
            .any(|c| c.contains("delete firewall.hiawan_awg")));
        assert!(flat
            .iter()
            .any(|c| c.contains("delete firewall.hiawan_awg_fwd_lan")));
        assert!(firewall_commands("", true).is_empty());
        assert!(firewall_commands("", false).is_empty());
    }

    #[test]
    fn sync_firewall_zone_without_iface_is_noop() {
        let mut logged = false;
        let ok = sync_firewall_zone("", true, &mut |_| logged = true);
        assert!(ok);
        assert!(!logged);
    }
}

/// Выбрать свободный IPv4 из той же /24, что и адрес другого туннеля
/// (WARP/MASQUE и AmneziaWG получают от Cloudflare один и тот же 172.16.0.2).
/// Возвращает `/32`, отличный от конфликтующего адреса.
pub fn alternate_ipv4(conflicting: &str) -> Option<String> {
    let ip = conflicting.split('/').next()?;
    let mut parts = ip.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        *slot = parts.next()?.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    let mut last = octets[3];
    for _ in 0..255 {
        last = last.wrapping_add(1);
        if last != octets[3] && last != 0 && last != 255 {
            break;
        }
    }
    Some(format!(
        "{}.{}.{}.{}/32",
        octets[0], octets[1], octets[2], last
    ))
}

#[cfg(test)]
mod ip_tests {
    use super::*;

    #[test]
    fn alternate_ipv4_avoids_collision() {
        assert_eq!(
            alternate_ipv4("172.16.0.2/32").as_deref(),
            Some("172.16.0.3/32")
        );
        assert_eq!(
            alternate_ipv4("172.16.0.3").as_deref(),
            Some("172.16.0.4/32")
        );
        assert_eq!(alternate_ipv4("bad"), None);
        assert_eq!(alternate_ipv4("1.2.3.4.5"), None);
    }

    #[test]
    fn disable_routing_removes_awg_outputs_rules_and_allow() {
        let spec = r#"{"version":2,"lists":{"x":{"domains_file":"/etc/hiawan/lists/x.txt"}},"outputs":{"direct":{"kind":"direct"},"awg0":{"kind":"plugin","plugin":"awg","iface":"awg0"}},"plugins":{"allow":["dnsd","awg"]},"rules":[{"name":"list-x","to":"x","out":"awg0"},{"name":"all","out":"direct"}]}"#;
        let out = disable_awg_routing(spec).unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(v["outputs"].get("awg0").is_none());
        assert!(v["outputs"].get("direct").is_some());
        let rules = v["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["out"], "direct");
        assert_eq!(v["plugins"]["allow"], serde_json::json!(["dnsd"]));
        assert!(v["lists"]["x"].is_object());
        assert!(disable_awg_routing("bad").is_err());
        assert!(disable_awg_routing("[]").is_err());
    }
}
