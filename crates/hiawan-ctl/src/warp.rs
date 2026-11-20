//! Менеджер Cloudflare WARP для `hiawan-ctl` (§24 ТЗ).
//! Криптотуннель и HTTP-клиент вынесены сюда; `steerd` ставит только
//! `ctmark` (route_id = 1). HTTP/TLS делегируется внешнему агенту (`curl`),
//! поэтому здесь формируются запросы и разбираются ответы, без TLS-стека.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hiawan_core::mark;
use std::os::unix::fs::PermissionsExt;
use std::string::{String, ToString};
use std::vec::Vec;

pub const WARP_API_BASE: &str = "https://cloudflareclient.com";
pub const WARP_REG_PATH: &str = "/v0a2158/reg";
pub const WARP_IFACE: &str = "wg_warp";
pub const WARP_TABLE_ID: u32 = 101;
pub const WARP_PREF: u32 = 1000;
pub const WARP_MTU: u32 = 1280;
pub const WARP_ROUTE_ID: u8 = 1;
/// fwmark на сокет самого WG (не путать с маршрутной меткой Hiawan).
pub const WARP_SOCKET_FWMARK: u32 = 0x0000_8000;
pub const WARP_HANDSHAKE_MAX_AGE_SEC: u64 = 150;
pub const WARP_PROBE_FAILURE_THRESHOLD: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarpDriver {
    Wireguard,
    AmneziaWg,
}

impl WarpDriver {
    pub fn select(obfuscation: bool, awg_available: bool) -> WarpDriver {
        if obfuscation && awg_available {
            WarpDriver::AmneziaWg
        } else {
            WarpDriver::Wireguard
        }
    }
    pub fn genl_family(&self) -> &'static str {
        match self {
            WarpDriver::Wireguard => "wireguard",
            WarpDriver::AmneziaWg => "amneziawg",
        }
    }
    pub fn interface_type(&self) -> &'static str {
        self.genl_family()
    }
    pub fn as_str(&self) -> &'static str {
        self.genl_family()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn address(&self) -> String {
        std::format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AwgParams {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
}

impl AwgParams {
    pub fn render(&self) -> String {
        std::format!(
            "jc {} jmin {} jmax {} s1 {} s2 {} h1 {} h2 {} h3 {} h4 {}",
            self.jc,
            self.jmin,
            self.jmax,
            self.s1,
            self.s2,
            self.h1,
            self.h2,
            self.h3,
            self.h4
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WarpProfile {
    pub device_id: String,
    pub access_token: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub ipv4: String,
    pub ipv6: String,
    pub client_id: String,
    pub endpoints: Vec<Endpoint>,
    pub awg: Option<AwgParams>,
    pub license: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarpError {
    Io(&'static str),
    BadJson,
    MissingField(&'static str),
    BadEndpoint(String),
    BadKey,
}

impl std::fmt::Display for WarpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WarpError::Io(s) => write!(f, "warp io: {s}"),
            WarpError::BadJson => write!(f, "некорректный JSON ответа Cloudflare"),
            WarpError::MissingField(s) => write!(f, "нет поля {s} в ответе Cloudflare"),
            WarpError::BadEndpoint(s) => write!(f, "некорректный endpoint: {s}"),
            WarpError::BadKey => write!(f, "не удалось сгенерировать X25519-ключи"),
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

/// `POST /v0a2158/reg` — тело и заголовки строго по Consumer API.
pub fn build_register_request(pubkey_b64: &str, tos: &str) -> HttpRequest {
    HttpRequest {
        method: "POST",
        url: std::format!("{}{}", WARP_API_BASE, WARP_REG_PATH),
        headers: vec![
            ("User-Agent".to_string(), "okhttp/3.12.1".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ],
        body: std::format!(
            "{{\"key\":\"{}\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"{}\",\"type\":\"Android\",\"locale\":\"en_US\"}}",
            pubkey_b64, tos
        ),
    }
}

/// `PUT /v0a2158/reg/{id}/account` для WAR+ лицензии.
pub fn build_license_request(profile: &WarpProfile, license: &str, token: &str) -> HttpRequest {
    HttpRequest {
        method: "PUT",
        url: std::format!(
            "{}{}/{}/account",
            WARP_API_BASE,
            WARP_REG_PATH,
            profile.device_id
        ),
        headers: vec![
            ("User-Agent".to_string(), "okhttp/3.12.1".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Authorization".to_string(),
                std::format!("Bearer {}", token),
            ),
        ],
        body: std::format!("{{\"license\":\"{}\"}}", license),
    }
}

fn field<'a>(v: &'a serde_json::Value, path: &[&str]) -> Option<&'a serde_json::Value> {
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

fn parse_endpoint(raw: &str) -> Result<Endpoint, WarpError> {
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

pub fn parse_register_response(text: &str) -> Result<WarpProfile, WarpError> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| WarpError::BadJson)?;
    // Сначала обязательные поля верхнего уровня — предсказуемый порядок отказов.
    let device_id = text_field(&v, &["id"], "id")?;
    let access_token = text_field(&v, &["token"], "token")?;
    let peer = field(&v, &["config", "peers"])
        .and_then(|p| p.get(0))
        .ok_or(WarpError::MissingField("config.peers[0]"))?;
    let endpoint_raw = text_field(peer, &["endpoint", "v4"], "config.peers[0].endpoint.v4")?;
    let mut endpoints = vec![parse_endpoint(&endpoint_raw)?];
    if let Some(v6) = field(peer, &["endpoint", "v6"]).and_then(|x| x.as_str()) {
        if let Ok(e) = parse_endpoint(v6) {
            endpoints.push(e);
        }
    }
    Ok(WarpProfile {
        device_id,
        access_token,
        private_key: String::new(), // задаётся локально при register
        peer_public_key: text_field(peer, &["public_key"], "peers[0].public_key")?,
        ipv4: text_field(
            &v,
            &["config", "interface", "addresses", "v4"],
            "interface.addresses.v4",
        )?,
        ipv6: text_field(
            &v,
            &["config", "interface", "addresses", "v6"],
            "interface.addresses.v6",
        )?,
        client_id: text_field(&v, &["config", "client_id"], "config.client_id")?,
        endpoints,
        awg: None,
        license: field(&v, &["account", "license"])
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
    })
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
    std::fs::write(path, json).map_err(|_| WarpError::Io("write warp.json"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| WarpError::Io("chmod 0600"))?;
    Ok(())
}

pub fn load_profile(path: &str) -> Result<WarpProfile, WarpError> {
    let text = std::fs::read_to_string(path).map_err(|_| WarpError::Io("read warp.json"))?;
    serde_json::from_str(&text).map_err(|_| WarpError::BadJson)
}

/// Команды создания/настройки `wg_warp`. Реальный genl-драйвер вызывается
/// системным слоем; здесь детерминированный текст команд.
pub fn render_interface_commands(profile: &WarpProfile, driver: WarpDriver) -> Vec<String> {
    let mut out = vec![
        std::format!(
            "ip link add dev {} type {}",
            WARP_IFACE,
            driver.interface_type()
        ),
        std::format!("ip address add {}/32 dev {}", profile.ipv4, WARP_IFACE),
        std::format!("ip -6 address add {}/128 dev {}", profile.ipv6, WARP_IFACE),
        std::format!("ip link set mtu {} dev {}", WARP_MTU, WARP_IFACE),
    ];
    let ep = profile
        .endpoints
        .first()
        .map(|e| e.address())
        .unwrap_or_default();
    let base = match driver {
        WarpDriver::Wireguard => "wg",
        WarpDriver::AmneziaWg => "awg",
    };
    let mut peer_cmd = std::format!(
        "{} set {} private-key {} peer {} endpoint {}",
        base,
        WARP_IFACE,
        profile.private_key,
        profile.peer_public_key,
        ep
    );
    if let Some(awg) = &profile.awg {
        peer_cmd.push(' ');
        peer_cmd.push_str(&awg.render());
    }
    out.push(peer_cmd);
    out.push(std::format!("ip link set {} up", WARP_IFACE));
    out
}

/// Защита от routing loop + привязка к битовой карте Hiawan.
pub fn render_anti_loop_rules(profile: &WarpProfile, wan_dev: &str, wan_gw: &str) -> Vec<String> {
    let mut out = vec![
        std::format!(
            "ip rule add fwmark {:#010x}/{} lookup {} pref {}",
            mark::fwmark_for_route(WARP_ROUTE_ID),
            format!("{:#010x}", mark::HIAWAN_ROUTE_MASK),
            WARP_TABLE_ID,
            WARP_PREF
        ),
        std::format!(
            "ip -6 rule add fwmark {:#010x}/{} lookup {} pref {}",
            mark::fwmark_for_route(WARP_ROUTE_ID),
            format!("{:#010x}", mark::HIAWAN_ROUTE_MASK),
            WARP_TABLE_ID,
            WARP_PREF
        ),
        std::format!(
            "ip route replace default dev {} table {}",
            WARP_IFACE,
            WARP_TABLE_ID
        ),
        std::format!(
            "ip -6 route replace default dev {} table {}",
            WARP_IFACE,
            WARP_TABLE_ID
        ),
    ];
    // Endpoint WARP всегда через основной wan, иначе туннель завернётся сам в себя.
    for ep in &profile.endpoints {
        if let Ok(ip) = ep.host.parse::<std::net::Ipv4Addr>() {
            out.push(std::format!(
                "ip route replace {}/32 via {} dev {}",
                ip,
                wan_gw,
                wan_dev
            ));
        }
    }
    // fwmark на сокет WG и Bypass для исходящих UDP пакетов самого туннеля.
    out.push(std::format!(
        "{} set {} fwmark {:#010x}",
        "wg",
        WARP_IFACE,
        WARP_SOCKET_FWMARK
    ));
    out.push(std::format!(
        "nft add rule inet hiawan output oifname \"{}\" ct mark set (ct mark & {:#010x}) | {:#010x}",
        WARP_IFACE, mark::HIAWAN_OPENWRT_MASK, mark::HIAWAN_BYPASS_BIT
    ));
    out
}

pub const DEFAULT_WARP_HOSTS: &[&str] = &[
    "162.159.192.1",
    "162.159.193.1",
    "162.159.195.1",
    "188.114.96.1",
    "188.114.97.1",
];

pub const DEFAULT_WARP_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 859, 864, 878, 880, 890, 894, 903, 908, 928, 934, 939, 942, 943, 945,
    946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506,
    3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742,
    8854, 8886,
];

#[derive(Debug, Clone)]
pub struct EndpointPool {
    pub candidates: Vec<Endpoint>,
    pub index: usize,
    pub failures: u32,
}

impl EndpointPool {
    pub fn default_pool() -> EndpointPool {
        let mut candidates = Vec::new();
        for host in DEFAULT_WARP_HOSTS {
            for port in DEFAULT_WARP_PORTS {
                candidates.push(Endpoint {
                    host: (*host).to_string(),
                    port: *port,
                });
            }
        }
        EndpointPool {
            candidates,
            index: 0,
            failures: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    pub fn current(&self) -> Option<&Endpoint> {
        self.candidates.get(self.index)
    }

    /// Бесшовный roam: следующий кандидат без разрыва интерфейса.
    pub fn advance(&mut self) -> Option<Endpoint> {
        if self.candidates.is_empty() {
            return None;
        }
        self.index = (self.index + 1) % self.candidates.len();
        self.failures = 0;
        self.current().cloned()
    }

    pub fn record_failure(&mut self) -> u32 {
        self.failures += 1;
        self.failures
    }
}

/// Нужен ли failover: handshake старше 150 c И/ИЛИ N провалов активной пробы.
pub fn needs_failover(last_handshake_age_sec: u64, probe_failures: u32) -> bool {
    last_handshake_age_sec > WARP_HANDSHAKE_MAX_AGE_SEC
        || probe_failures >= WARP_PROBE_FAILURE_THRESHOLD
}

pub fn render_endpoint_roam(profile: &WarpProfile, ep: &Endpoint, driver: WarpDriver) -> String {
    let base = match driver {
        WarpDriver::Wireguard => "wg",
        WarpDriver::AmneziaWg => "awg",
    };
    std::format!(
        "{} set {} peer {} endpoint {}",
        base,
        WARP_IFACE,
        profile.peer_public_key,
        ep.address()
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogAction {
    Healthy,
    Roam,
    FailOpen,
}

pub fn watchdog_tick(
    last_handshake_age_sec: u64,
    probe_failures: u32,
    pool: &mut EndpointPool,
) -> WatchdogAction {
    if !needs_failover(last_handshake_age_sec, probe_failures) {
        return WatchdogAction::Healthy;
    }
    if pool.advance().is_some() {
        WatchdogAction::Roam
    } else {
        WatchdogAction::FailOpen
    }
}

#[cfg(test)]
mod tests;
