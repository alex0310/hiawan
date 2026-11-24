//! Включение MASQUE-транспорта на зарегистрированном устройстве WARP
//! (порт `wb_enroll_masque` из steer/wbreg.c): PATCH `/v0a4471/reg/<id>`
//! с заголовками клиента Android и P-256 ключом. Ответ отдаёт публичный
//! ключ сервера (PEM) для сверки при рукопожатии, точку входа и адреса
//! туннеля. Sans-I/O: HTTP выполняет внешний curl.

use crate::warp::api::{field, HttpRequest, WarpError};
use crate::warp::{Endpoint, WarpProfile, WARP_API_BASE, WARP_API_HOST};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hiawan_masque::cert as mcert;
use ring::signature::EcdsaKeyPair;
use serde::{Deserialize, Serialize};

/// Префикс API, с которым работает включение MASQUE (steer: MQ_PATH).
pub const MASQUE_REG_PREFIX: &str = "/v0a4471/reg";
/// Заголовки клиента Android, с которыми включение принимает Cloudflare.
pub const MASQUE_USER_AGENT: &str = "WARP for Android";
pub const MASQUE_CLIENT_VERSION: &str = "a-6.35-4471";

/// Профиль MASQUE (секретен: `access_token`/`client_key_b64`; 0600).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MasqueProfile {
    pub device_id: String,
    pub access_token: String,
    /// Приватный ключ P-256, base64 PKCS#8.
    pub client_key_b64: String,
    /// Публичный ключ сервера (SPKI DER, base64) — сверяется в рукопожатии.
    pub server_spki_b64: String,
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    /// Хост точки MASQUE (порт API не значим — выбирает клиент).
    pub endpoint_host: String,
}

/// Генерация P-256-ключа локально (`ring`, без внешних утилит):
/// `(pkcs8_b64, публичная точка SEC1, key_pair)`.
pub fn generate_p256_keypair() -> Result<(String, Vec<u8>, EcdsaKeyPair), WarpError> {
    let (pkcs8, key) = mcert::generate_client_key().map_err(|_| WarpError::BadKey)?;
    let public = mcert::public_from_ring(&key);
    Ok((STANDARD.encode(pkcs8), public, key))
}

/// SPKI публичного ключа сервера из PEM-поля ответа.
/// Живой ответ MASQUE кладёт в `public_key` **готовый** P-256 SPKI
/// (`-----BEGIN PUBLIC KEY-----`); старый путь отдавал X.509-сертификат —
/// поддерживаем оба. PEM может нести буквальные `\n` после JSON-разбора.
pub fn pem_to_spki_b64(pem: &str) -> Option<String> {
    let body = hiawan_masque::cert::pem_body(pem)?;
    let der = STANDARD.decode(body).ok()?;
    if pem.contains("BEGIN PUBLIC KEY") {
        // Точная длина и заголовок P-256 SPKI (HEAD от p256_spki).
        let expected = mcert::p256_spki(&[0x04u8; 65])?;
        if der.len() != mcert::SPKI_P256_LEN || der[..26] != expected[..26] {
            return None;
        }
        return Some(STANDARD.encode(der));
    }
    // Сертификат: вытаскиваем SPKI листа.
    let spki = mcert::cert_spki(&der)?;
    Some(STANDARD.encode(spki))
}

/// Адрес без порта из `endpoint.v4/v6` ответа (порт у Cloudflare не значим).
pub fn endpoint_host(raw: &str) -> String {
    if let Some(stripped) = raw.strip_prefix('[') {
        return stripped.split(']').next().unwrap_or_default().to_string();
    }
    match raw.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host.to_string(),
        _ => raw.to_string(),
    }
}

/// `PATCH /v0a4471/reg/<id>` — включение MASQUE на устройстве.
pub fn build_masque_enroll_request(profile: &WarpProfile, spki_b64: &str) -> HttpRequest {
    HttpRequest {
        method: "PATCH",
        url: std::format!(
            "{}{}/{}",
            WARP_API_BASE,
            MASQUE_REG_PREFIX,
            profile.device_id
        ),
        headers: vec![
            ("Host".to_string(), WARP_API_HOST.to_string()),
            ("User-Agent".to_string(), MASQUE_USER_AGENT.to_string()),
            (
                "CF-Client-Version".to_string(),
                MASQUE_CLIENT_VERSION.to_string(),
            ),
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Authorization".to_string(),
                std::format!("Bearer {}", profile.access_token),
            ),
        ],
        body: std::format!(
            "{{\"key\":\"{spki_b64}\",\"key_type\":\"secp256r1\",\"tunnel_type\":\"masque\"}}"
        ),
    }
}

/// Разбор ответа включения: допускается обёртка `result`; обязательны ключ
/// сервера и точка входа; `client_id`/`ipv6` опциональны.
/// `client_key_b64` — приватный PKCS#8 (уходит в конфиг демона), SPKI того же
/// ключа уже отправлен в запросе enroll.
pub fn parse_masque_enroll_response(
    text: &str,
    client_key_b64: &str,
    device: &WarpProfile,
) -> Result<MasqueProfile, WarpError> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| WarpError::BadJson)?;
    let root = v.get("result").unwrap_or(&v);
    let pem = field(root, &["config", "peers"])
        .and_then(|p| p.get(0))
        .and_then(|p| p.get("public_key"))
        .and_then(|x| x.as_str())
        .ok_or(WarpError::MissingField("config.peers[0].public_key"))?;
    let server_spki_b64 =
        pem_to_spki_b64(pem).ok_or(WarpError::MissingField("config.peers[0].public_key (SPKI)"))?;
    let ep_v4 = field(root, &["config", "peers"])
        .and_then(|p| p.get(0))
        .and_then(|p| p.get("endpoint"))
        .and_then(|e| e.get("v4"))
        .and_then(|x| x.as_str())
        .map(endpoint_host)
        .unwrap_or_default();
    let ep_v6 = field(root, &["config", "peers"])
        .and_then(|p| p.get(0))
        .and_then(|p| p.get("endpoint"))
        .and_then(|e| e.get("v6"))
        .and_then(|x| x.as_str())
        .map(endpoint_host)
        .unwrap_or_default();
    if server_spki_b64.is_empty() || (ep_v4.is_empty() && ep_v6.is_empty()) {
        return Err(WarpError::MissingField("config.peers[0].endpoint"));
    }
    Ok(MasqueProfile {
        device_id: device.device_id.clone(),
        access_token: device.access_token.clone(),
        client_key_b64: client_key_b64.to_string(),
        server_spki_b64,
        ipv4: field(root, &["config", "interface", "addresses", "v4"])
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string(),
        ipv6: field(root, &["config", "interface", "addresses", "v6"])
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string(),
        endpoint_host: if ep_v4.is_empty() { ep_v6 } else { ep_v4 },
    })
}

/// Сохранение/чтение профиля MASQUE с правами 0600 (общие с WARP).
pub fn save_masque_profile(path: &str, p: &MasqueProfile) -> Result<(), WarpError> {
    let json = serde_json::to_string_pretty(p).map_err(|_| WarpError::BadJson)?;
    crate::warp::api::write_secret_file(path, &json)
}

pub fn load_masque_profile(path: &str) -> Result<MasqueProfile, WarpError> {
    let text = crate::warp::api::read_profile_file(path)?;
    serde_json::from_str(&text).map_err(|_| WarpError::BadJson)
}

/// Порты точки MASQUE для перебора (steer/wbmain.c: MQ_PORTS).
pub const MASQUE_PORTS: &[u16] = &[443, 500, 1701, 4500, 4443, 8443, 8095];

/// Кандидаты точек из профиля: хост × порты.
pub fn masque_endpoint_candidates(host: &str) -> Vec<Endpoint> {
    MASQUE_PORTS
        .iter()
        .map(|port| Endpoint {
            host: host.to_string(),
            port: *port,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warp::parse_register_response;

    fn device() -> WarpProfile {
        let reg = r#"{"id":"dev-1","token":"tok-1","config":{
            "client_id":"cid",
            "peers":[{"public_key":"PEERKEY","endpoint":{"v4":"162.159.192.1:2408","v6":"[2606:4700:d0::a29f:c001]:2408"}}],
            "interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:d0::2"}}}}"#;
        parse_register_response(reg).unwrap()
    }

    #[test]
    fn keypair_is_local_and_32_bytes() {
        let (pkcs8_1, pub_1, _) = generate_p256_keypair().unwrap();
        let spki = mcert::p256_spki(&pub_1).unwrap();
        assert_eq!(spki.len(), mcert::SPKI_P256_LEN);
        let (pkcs8_2, pub_2, _) = generate_p256_keypair().unwrap();
        assert_ne!(pub_1, pub_2);
        assert_ne!(pkcs8_1, pkcs8_2);
        assert!(pkcs8_1.len() > 100);
    }

    #[test]
    fn spki_from_both_pem_shapes() {
        let (_, _, key) = generate_p256_keypair().unwrap();
        let rng = ring::rand::SystemRandom::new();
        let der = mcert::client_cert(&key, &rng, 1_700_000_000, [3u8; 8]).unwrap();
        let want = STANDARD.encode(mcert::cert_spki(&der).unwrap());
        // Живой MASQUE: PEM уже содержит SPKI.
        let raw = std::format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
            want
        );
        assert_eq!(pem_to_spki_b64(&raw).as_deref(), Some(want.as_str()));
        // Буквальные \n из JSON тоже вырезаются.
        let lit = raw.replace('\n', r"\n");
        assert_eq!(pem_to_spki_b64(&lit).as_deref(), Some(want.as_str()));
        // Старый путь: PEM с X.509-сертификатом.
        let cert_pem = std::format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
            STANDARD.encode(&der)
        );
        assert_eq!(pem_to_spki_b64(&cert_pem).as_deref(), Some(want.as_str()));
        // Мусор и не-P256 SPKI отвергаются.
        assert_eq!(pem_to_spki_b64("garbage"), None);
        let bad = std::format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
            STANDARD.encode([0u8; mcert::SPKI_P256_LEN])
        );
        assert_eq!(pem_to_spki_b64(&bad), None);
    }

    #[test]
    fn endpoint_host_strips_port_and_brackets() {
        assert_eq!(endpoint_host("162.159.198.1:0"), "162.159.198.1");
        assert_eq!(
            endpoint_host("[2606:4700:d1::a29f:c305]:0"),
            "2606:4700:d1::a29f:c305"
        );
        assert_eq!(
            endpoint_host("engage.cloudflareclient.com:443"),
            "engage.cloudflareclient.com"
        );
        assert_eq!(endpoint_host("162.159.198.1"), "162.159.198.1");
    }

    #[test]
    fn enroll_request_shape() {
        let p = device();
        let r = build_masque_enroll_request(&p, "SPKIB64");
        assert_eq!(r.method, "PATCH");
        assert_eq!(r.url, "https://cloudflareclient.com/v0a4471/reg/dev-1");
        assert!(r.body.contains("\"key_type\":\"secp256r1\""));
        assert!(r.body.contains("\"tunnel_type\":\"masque\""));
        assert!(r.body.contains("\"key\":\"SPKIB64\""));
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k == "User-Agent" && v == "WARP for Android"));
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k == "CF-Client-Version" && v == "a-6.35-4471"));
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer tok-1"));
    }

    #[test]
    fn enroll_response_parses_direct_and_result_wrapper() {
        let (spki_b64, _, _) = generate_p256_keypair().unwrap();
        let p = device();
        let (_, _, peer_key) = generate_p256_keypair().unwrap();
        let rng = ring::rand::SystemRandom::new();
        let peer_der = mcert::client_cert(&peer_key, &rng, 1_700_000_000, [1u8; 8]).unwrap();
        let peer_spki = STANDARD.encode(mcert::cert_spki(&peer_der).unwrap());
        let pem = std::format!(
            "-----BEGIN PUBLIC KEY-----\\n{}\\n-----END PUBLIC KEY-----",
            peer_spki
        );
        let body = serde_json::json!({
            "result": {
                "id": "dev-1",
                "config": {
                    "peers": [{
                        "public_key": pem,
                        "endpoint": {
                            "v4": "162.159.198.7:0",
                            "v6": "[2606:4700:d1::a29f:c307]:0"
                        }
                    }],
                    "interface": {
                        "addresses": {"v4": "172.16.0.5", "v6": "2606:4700:110::5"}
                    }
                }
            }
        })
        .to_string();
        let m = parse_masque_enroll_response(&body, &spki_b64, &p).unwrap();
        assert_eq!(m.device_id, "dev-1");
        assert_eq!(m.server_spki_b64, peer_spki);
        assert_eq!(m.endpoint_host, "162.159.198.7");
        assert_eq!(m.ipv4, "172.16.0.5");
        assert_eq!(m.ipv6, "2606:4700:110::5");
        assert_eq!(m.client_key_b64, spki_b64);
        // IPv4 отсутствует — берём IPv6-точку.
        let only6 = serde_json::json!({
            "result": {
                "config": {
                    "peers": [{
                        "public_key": pem,
                        "endpoint": {"v6": "[2606:4700:d1::a29f:c307]:0"}
                    }],
                    "interface": {"addresses": {"v4": "172.16.0.5"}}
                }
            }
        })
        .to_string();
        let m6 = parse_masque_enroll_response(&only6, &spki_b64, &p).unwrap();
        assert_eq!(m6.endpoint_host, "2606:4700:d1::a29f:c307");
        assert_eq!(m6.ipv6, "");
    }

    #[test]
    fn enroll_response_rejects_incomplete() {
        let p = device();
        let spki = "k".to_string();
        assert!(matches!(
            parse_masque_enroll_response("garbage", &spki, &p),
            Err(WarpError::BadJson)
        ));
        let no_key = r#"{"result":{"config":{"peers":[{"endpoint":{"v4":"1.2.3.4:0"}}]}}}"#;
        assert!(matches!(
            parse_masque_enroll_response(no_key, &spki, &p),
            Err(WarpError::MissingField("config.peers[0].public_key"))
        ));
        let no_ep = r#"{"result":{"config":{"peers":[{"public_key":"x"}]}}}"#;
        assert!(matches!(
            parse_masque_enroll_response(no_ep, &spki, &p),
            Err(WarpError::MissingField("config.peers[0].public_key (SPKI)"))
        ));
    }

    #[test]
    fn profile_roundtrip_0600() {
        use std::os::unix::fs::PermissionsExt;
        let p = MasqueProfile {
            device_id: "d".into(),
            access_token: "t".into(),
            client_key_b64: "k".into(),
            server_spki_b64: "s".into(),
            ipv4: "172.16.0.2".into(),
            ipv6: String::new(),
            endpoint_host: "162.159.198.1".into(),
        };
        let dir = std::env::temp_dir().join("hiawan-masque-profile-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("m.json");
        let path_str = path.to_str().unwrap();
        save_masque_profile(path_str, &p).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(load_masque_profile(path_str).unwrap(), p);
        assert!(matches!(
            load_masque_profile("/no/such/masque.json"),
            Err(WarpError::Io(_))
        ));
    }

    #[test]
    fn candidates_cover_all_ports() {
        let c = masque_endpoint_candidates("162.159.198.1");
        assert_eq!(c.len(), MASQUE_PORTS.len());
        assert_eq!(c[0].address(), "162.159.198.1:443");
        assert_eq!(c.last().unwrap().address(), "162.159.198.1:8095");
    }
}
