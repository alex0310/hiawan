//! HTTP-слой WARP: сборка запросов, разбор ответов, работа с профилем.
//! Sans-I/O: только строки и файлы профиля; сеть выполняет внешний curl.

use super::{Endpoint, WarpProfile, WARP_API_BASE, WARP_API_HOST, WARP_REG_PATH};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::string::{String, ToString};
use std::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarpError {
    Io(&'static str),
    BadJson,
    MissingField(&'static str),
    BadEndpoint(String),
    BadKey,
    /// Ответ Cloudflare на PUT /account не подтвердил WAR+.
    LicenseNotActive,
}

impl std::fmt::Display for WarpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WarpError::Io(s) => write!(f, "warp io: {s}"),
            WarpError::BadJson => write!(f, "некорректный JSON ответа Cloudflare"),
            WarpError::MissingField(s) => write!(f, "нет поля {s} в ответе Cloudflare"),
            WarpError::BadEndpoint(s) => write!(f, "некорректный endpoint: {s}"),
            WarpError::BadKey => write!(f, "не удалось сгенерировать X25519-ключи"),
            WarpError::LicenseNotActive => {
                write!(f, "Cloudflare не подтвердил WAR+ (account_type/warp_plus)")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// `POST /<prefix>/reg` — тело и заголовки строго по Consumer API.
pub fn build_register_request(pubkey_b64: &str, tos: &str) -> HttpRequest {
    build_register_request_for_prefix(WARP_REG_PATH, pubkey_b64, tos)
}

pub fn build_register_request_for_prefix(
    reg_prefix: &str,
    pubkey_b64: &str,
    tos: &str,
) -> HttpRequest {
    HttpRequest {
        method: "POST",
        url: std::format!("{}{}", WARP_API_BASE, reg_prefix),
        headers: vec![
            ("Host".to_string(), WARP_API_HOST.to_string()),
            ("User-Agent".to_string(), "okhttp/3.12.1".to_string()),
            ("CF-Client-Version".to_string(), "a-6.11-2223".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ],
        body: std::format!(
            "{{\"key\":\"{}\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"{}\",\"model\":\"PC\",\"type\":\"Android\",\"locale\":\"en_US\"}}",
            pubkey_b64, tos
        ),
    }
}

/// `PATCH /<prefix>/reg/<id>` — включение устройства. POST/reg создаёт устройство
/// с `warp_enabled=false`: рукопожатие есть, но Cloudflare молча роняет данные.
/// Без этого шага туннель не несёт трафик (проверено в steer/wbreg.c).
pub fn build_enable_request(reg_prefix: &str, profile: &WarpProfile) -> HttpRequest {
    HttpRequest {
        method: "PATCH",
        url: std::format!("{}{}/{}", WARP_API_BASE, reg_prefix, profile.device_id),
        headers: vec![
            ("Host".to_string(), WARP_API_HOST.to_string()),
            ("User-Agent".to_string(), "okhttp/3.12.1".to_string()),
            ("CF-Client-Version".to_string(), "a-6.11-2223".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Authorization".to_string(),
                std::format!("Bearer {}", profile.access_token),
            ),
        ],
        body: "{\"warp_enabled\":true}".to_string(),
    }
}

/// Подтверждение включения: 2xx и `warp_enabled=true` (resp. `result.warp_enabled`).
pub fn parse_enable_response(text: &str, status: Option<u16>) -> bool {
    if !status.is_some_and(|s| (200..300).contains(&s)) {
        return false;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    let root = v.get("result").unwrap_or(&v);
    match root.get("warp_enabled") {
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::String(s)) => s == "true",
        _ => false,
    }
}

/// Нужен ли fallback на другой префикс API по HTTP-коду/ошибке curl.
pub fn should_fallback_register(status: Option<u16>, curl_ok: bool) -> bool {
    if !curl_ok {
        return true;
    }
    matches!(status, Some(404 | 522 | 524))
}

/// `PUT /<prefix>/{id}/account` для WAR+ лицензии.
pub fn build_license_request(profile: &WarpProfile, license: &str, token: &str) -> HttpRequest {
    build_license_request_for_prefix(WARP_REG_PATH, profile, license, token)
}

pub fn build_license_request_for_prefix(
    reg_prefix: &str,
    profile: &WarpProfile,
    license: &str,
    token: &str,
) -> HttpRequest {
    HttpRequest {
        method: "PUT",
        url: std::format!(
            "{}{}/{}/account",
            WARP_API_BASE,
            reg_prefix,
            profile.device_id
        ),
        headers: vec![
            ("Host".to_string(), WARP_API_HOST.to_string()),
            ("User-Agent".to_string(), "okhttp/3.12.1".to_string()),
            ("CF-Client-Version".to_string(), "a-6.11-2223".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Authorization".to_string(),
                std::format!("Bearer {}", token),
            ),
        ],
        body: std::format!("{{\"license\":\"{}\"}}", license),
    }
}

pub fn register_prefix_from_url(url: &str) -> Option<String> {
    let rest = url.strip_prefix(WARP_API_BASE)?;
    let idx = rest.rfind("/reg")?;
    Some(rest[..idx + 4].to_string())
}

pub fn field<'a>(v: &'a serde_json::Value, path: &[&str]) -> Option<&'a serde_json::Value> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p)?;
    }
    Some(cur)
}

fn text_field(
    v: &serde_json::Value,
    path: &[&str],
    name: &'static str,
) -> Result<String, WarpError> {
    Ok(field(v, path)
        .and_then(|x| x.as_str())
        .ok_or(WarpError::MissingField(name))?
        .to_string())
}

pub fn parse_endpoint(raw: &str) -> Result<Endpoint, WarpError> {
    let (host, port) = raw
        .rsplit_once(':')
        .ok_or_else(|| WarpError::BadEndpoint(raw.to_string()))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| WarpError::BadEndpoint(raw.to_string()))?;
    if host.is_empty() {
        return Err(WarpError::BadEndpoint(raw.to_string()));
    }
    Ok(Endpoint {
        host: host.to_string(),
        port,
    })
}

/// Хост без порта из `addr:port` / `[v6]:port`.
fn endpoint_host(raw: &str) -> Option<(String, u16)> {
    let (host, port) = raw.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    (!host.is_empty()).then(|| (host.to_string(), port))
}

/// Ответ Cloudflare отдаёт `endpoint.v4/v6` с портом 0, а реальные порты — в
/// `endpoint.ports` (`[2408,500,1701,4500]`) и `endpoint.host`
/// (`engage.cloudflareclient.com:2408`). Собираем рабочие пары host:port.
fn parse_register_endpoints(peer: &serde_json::Value) -> Vec<Endpoint> {
    let mut out: Vec<Endpoint> = Vec::new();
    let mut push = |e: Endpoint| {
        if e.port != 0 && !out.contains(&e) {
            out.push(e);
        }
    };
    let mut ports: Vec<u16> = field(peer, &["endpoint", "ports"])
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|p| p.as_u64())
                .filter_map(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .collect()
        })
        .unwrap_or_default();
    let mut bases: Vec<(String, u16)> = Vec::new();
    for key in ["v4", "v6"] {
        if let Some(raw) = field(peer, &["endpoint", key]).and_then(|x| x.as_str()) {
            if let Some((host, port)) = endpoint_host(raw) {
                bases.push((host, port));
            }
        }
    }
    if ports.is_empty() {
        ports.extend(bases.iter().map(|(_, p)| *p).filter(|p| *p != 0));
    }
    if ports.is_empty() {
        ports.push(2408);
    }
    // Порядок: назначенный v4-адрес со всеми портами (младший порт первым —
    // обычно 2408), затем hostname, затем v6. Роум watchdog добирает пулы.
    for (host, _) in &bases {
        for port in &ports {
            push(Endpoint {
                host: host.clone(),
                port: *port,
            });
        }
        if let Some(h) = field(peer, &["endpoint", "host"]).and_then(|x| x.as_str()) {
            if let Ok(e) = parse_endpoint(h) {
                push(e);
            }
        }
    }
    out
}

pub fn parse_register_response(text: &str) -> Result<WarpProfile, WarpError> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| WarpError::BadJson)?;
    // Прямой API отдаёт поля сверху, реле оборачивает в `result` (как в steer/wbreg.c).
    let root = v.get("result").unwrap_or(&v);
    // Сначала обязательные поля — предсказуемый порядок отказов.
    let device_id = text_field(root, &["id"], "id")?;
    let access_token = text_field(root, &["token"], "token")?;
    let peer = field(root, &["config", "peers"])
        .and_then(|p| p.get(0))
        .ok_or(WarpError::MissingField("config.peers[0]"))?;
    let endpoints = parse_register_endpoints(peer);
    if endpoints.is_empty() {
        return Err(WarpError::MissingField("config.peers[0].endpoint"));
    }
    Ok(WarpProfile {
        device_id,
        access_token,
        private_key: String::new(), // задаётся локально при register
        peer_public_key: text_field(peer, &["public_key"], "peers[0].public_key")?,
        ipv4: text_field(
            root,
            &["config", "interface", "addresses", "v4"],
            "interface.addresses.v4",
        )?,
        // Некоторые ответы/ручные профили не несут IPv6 или client_id.
        ipv6: optional_text(root, &["config", "interface", "addresses", "v6"]),
        client_id: optional_text(root, &["config", "client_id"]),
        endpoints,
        awg: None,
        license: field(root, &["account", "license"])
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
        account_type: None,
        warp_plus: false,
    })
}

fn optional_text(v: &serde_json::Value, path: &[&str]) -> String {
    field(v, path)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

/// Генерация X25519-пары локально, без внешнего `wg`.
pub fn generate_keypair() -> Result<(String, String), WarpError> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|_| WarpError::BadKey)?;
    let secret = x25519_dalek::StaticSecret::from(seed);
    let public = x25519_dalek::PublicKey::from(&secret);
    Ok((
        STANDARD.encode(secret.as_bytes()),
        STANDARD.encode(public.as_bytes()),
    ))
}

pub fn save_profile(path: &str, profile: &WarpProfile) -> Result<(), WarpError> {
    let json = serde_json::to_string_pretty(profile).map_err(|_| WarpError::BadJson)?;
    write_secret_file(path, &json)
}

/// Запись секретного файла (токен/ключ) с правами 0600.
pub fn write_secret_file(path: &str, json: &str) -> Result<(), WarpError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    // Создаём сразу с 0600: `fs::write` + последующий chmod оставляет окно,
    // когда токен/ключ читаем всем пользователям.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| WarpError::Io("write warp.json"))?;
    f.write_all(json.as_bytes())
        .map_err(|_| WarpError::Io("write warp.json"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| WarpError::Io("chmod 0600"))?;
    Ok(())
}

/// Чтение файла профиля (общее для WARP и MASQUE).
pub fn read_profile_file(path: &str) -> Result<String, WarpError> {
    std::fs::read_to_string(path).map_err(|_| WarpError::Io("read profile"))
}

pub fn load_profile(path: &str) -> Result<WarpProfile, WarpError> {
    let text = read_profile_file(path)?;
    serde_json::from_str(&text).map_err(|_| WarpError::BadJson)
}
