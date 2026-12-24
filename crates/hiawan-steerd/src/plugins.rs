//! Супервизор резидентных плагинов (§25, запуск/надзор по `CompilePlan`).
//! Чистая часть: разбор спеки, выбор действий `PluginStart/Stop`, состояние
//! плагинов, расчёт backoff и путей. Системные вызовы (fork/exec/wait/kill,
//! rlimit, чтение `/proc`) живут в обвязке демона.

use hiawan_core::compile::{self, CompileError};
use hiawan_core::model::Spec;
use hiawan_core::plan::{CompilePlan, PlanAction};
use hiawan_core::spec::{self, SpecError};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::string::{String, ToString};
use std::vec::Vec;

pub const MAX_RESIDENT_PLUGINS: usize = 2;
pub const PLUGIN_EXEC_PREFIX: &str = "/usr/libexec/hiawan/plugin-";
pub const PLUGIN_RUN_BASE: &str = "/run/hiawan/plugins";
pub const DEFAULT_SPEC_PATH: &str = "/etc/hiawan/spec.json";
pub const RESPAWN_BACKOFF_MS: [u64; 5] = [1000, 2000, 4000, 8000, 30_000];
pub const STOP_TIMEOUT_MS: u64 = 3000;
/// Максимум ожидания маркера готовности после fork/exec плагина.
pub const READY_TIMEOUT_MS: u64 = 2000;
pub const RSS_LIMIT_KB: u64 = 5120;
pub const RLIMIT_AS_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyError {
    SpecRead(String),
    Spec(SpecError),
    Compile(CompileError),
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplyError::SpecRead(e) => write!(f, "не удалось прочитать спеку: {e}"),
            ApplyError::Spec(e) => write!(f, "{e}"),
            ApplyError::Compile(e) => write!(f, "ошибка компиляции: {e}"),
        }
    }
}

impl std::error::Error for ApplyError {}

/// Параметры запуска плагина fptn, извлечённые из спеки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FptnPluginConfig {
    pub output_name: String,
    /// `keepalive_idle` из спеки в секундах: `None` — значения плагина по
    /// умолчанию, `Some(0)` — отключить пинги и детект мёртвого туннеля.
    pub keepalive_idle: Option<u32>,
    pub access_token: String,
    pub vpn_dns: Vec<String>,
    pub route_id: u8,
    /// Decoy SNI for the reality-mode ClientHello. Upstream defaults to
    /// `google.com`; the FPTN server selects a cached ServerHello by this name.
    /// An empty value lets the plugin apply its own default.
    pub sni: String,
    /// Optional comma-separated server names from the token. Empty means all.
    pub preferred_server: String,
    /// Стратегия пула: rolling/dual/triple/browser-mimicry.
    pub connection_strategy: String,
    pub bypass_method: String,
    /// Время жизни туннеля: число секунд, `Nm` или `Nh`.
    pub tunnel_lifetime: String,
    /// Split-tunnel gate from the spec (`enable_split_tunnel`).
    pub enable_split_tunnel: bool,
    /// Split-tunnel mode from the spec (`split_tunnel_mode`).
    pub split_tunnel_mode: String,
    /// Domain list file from the spec (`split_tunnel_domains_file`).
    pub split_tunnel_domains_file: String,
    /// Network exceptions from the spec (`exclude_tunnel_networks`).
    pub exclude_tunnel_networks: Vec<String>,
}

pub use crate::awg_config::{extract_awg_config, AwgPluginConfig};

#[path = "plugins/box_config.rs"]
mod box_config;
pub use box_config::{extract_box_configs, BoxPluginConfig};

impl FptnPluginConfig {
    pub fn fwmark(&self) -> u32 {
        (self.route_id as u32) << 16
    }

    pub fn table(&self) -> u32 {
        hiawan_core::mark::table_for_route(self.route_id).unwrap_or(0)
    }

    pub fn rule_priority(&self) -> u32 {
        5100 + self.route_id as u32
    }
}

/// Результат разбора/компиляции спеки без мутации runtime-состояния.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPlan {
    pub generation: u32,
    pub plan: CompilePlan,
    pub plugin_names: Vec<String>,
    /// JSON-фрагмент секции `dns` для `plugin-dnsd` (если есть).
    pub dns_config: Option<Value>,
    /// Конфиги fptn-плагинов (по output-ам в порядке BTreeMap).
    pub fptn_configs: Vec<FptnPluginConfig>,
    /// Конфиги `plugin-box` (продолжают нумерацию route_id после fptn).
    pub box_configs: Vec<BoxPluginConfig>,
    /// Конфиг awg-конфигуратора (не резидентный плагин).
    pub awg_config: Option<AwgPluginConfig>,
}

/// Прочитать, разобрать и скомпилировать спеку. Ошибка не меняет состояние.
pub fn prepare_spec(spec_path: &Path) -> Result<PreparedPlan, ApplyError> {
    let text = fs::read_to_string(spec_path)
        .map_err(|e| ApplyError::SpecRead(format!("{}: {e}", spec_path.display())))?;
    prepare_spec_text(&text)
}

/// Разбор/компиляция из текста (удобно для тестов и ctl).
pub fn prepare_spec_text(text: &str) -> Result<PreparedPlan, ApplyError> {
    let mut spec = spec::parse_spec(text).map_err(ApplyError::Spec)?;
    resolve_output_secrets(&mut spec).map_err(ApplyError::SpecRead)?;
    let plan = compile::compile(&spec).map_err(ApplyError::Compile)?;
    let plugin_names = plugin_names_from_plan(&plan);
    let dns_config = extract_dns_config(text);
    let fptn_configs = extract_fptn_configs(&spec);
    let box_configs = extract_box_configs(&spec, fptn_configs.len().saturating_add(2) as u8);
    let awg_config = extract_awg_config(&spec);
    Ok(PreparedPlan {
        generation: plan.generation,
        plan,
        plugin_names,
        dns_config,
        fptn_configs,
        box_configs,
        awg_config,
    })
}

/// Разрешить `file:...` в параметрах плагинов перед компиляцией.
/// Инлайн-значения остаются нетронутыми (обратная совместимость).
fn resolve_output_secrets(spec: &mut Spec) -> Result<(), String> {
    for output in spec.outputs.values_mut() {
        for field in [
            &mut output.access_token,
            &mut output.private_key,
            &mut output.peer_public_key,
            &mut output.header_protection_key,
        ] {
            if let Some(value) = field.as_mut() {
                *value = crate::secrets::resolve(value)?;
            }
        }
        if let Some(box_config) = output.box_config.as_mut() {
            box_config.credential = crate::secrets::resolve(&box_config.credential)?;
        }
    }
    Ok(())
}

/// Извлечь имена из `PluginStart` в порядке появления, без дублей.
pub fn plugin_names_from_plan(plan: &CompilePlan) -> Vec<String> {
    let mut out = Vec::new();
    for action in &plan.actions {
        if let PlanAction::PluginStart { name } = action {
            if !out.iter().any(|n| n == name) {
                out.push(name.clone());
            }
        }
    }
    out
}

/// Достать секцию `dns` исходной спеки как JSON-значение для `plugin-dnsd`.
/// При ошибке разбора возвращает `None` (валидация спеки отлавливает это раньше).
pub fn extract_dns_config(text: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(text).ok()?;
    v.get("dns").cloned().filter(|d| !d.is_null())
}

/// Извлечь конфиги fptn-плагинов из спеки. route_id назначается детерминированно
/// по порядку fptn-outputs в BTreeMap (имена отсортированы), начиная с 2.
pub fn extract_fptn_configs(spec: &hiawan_core::model::Spec) -> Vec<FptnPluginConfig> {
    let mut out = Vec::new();
    // route_id=1 зарезервирован WARP/MASQUE; туннели плагинов начинают с 2,
    // иначе их fwmark 0x10000 уходит в таблицу 101 MASQUE ещё до логина.
    let mut next_route_id: u8 = 2;
    for (name, output) in &spec.outputs {
        if output.kind != hiawan_core::model::OutputKind::Plugin {
            continue;
        }
        if output.plugin.as_deref() != Some("fptn") {
            continue;
        }
        let access_token = output.access_token.clone().unwrap_or_default();
        let vpn_dns = output
            .vpn_dns
            .as_ref()
            .map(|s| vec![s.clone()])
            .unwrap_or_default();
        let sni = output.sni.clone().unwrap_or_default();
        let preferred_server = output.preferred_server.clone().unwrap_or_default();
        let enable_split_tunnel = output.enable_split_tunnel.unwrap_or(false);
        let split_tunnel_mode = output.split_tunnel_mode.clone().unwrap_or_default();
        let split_tunnel_domains_file =
            output.split_tunnel_domains_file.clone().unwrap_or_default();
        let exclude_tunnel_networks = output.exclude_tunnel_networks.clone();
        out.push(FptnPluginConfig {
            output_name: name.clone(),
            keepalive_idle: output.keepalive_idle,
            access_token,
            vpn_dns,
            route_id: next_route_id,
            sni,
            preferred_server,
            connection_strategy: output.connection_strategy.clone().unwrap_or_default(),
            bypass_method: output.bypass_method.clone().unwrap_or_default(),
            tunnel_lifetime: output.tunnel_lifetime.clone().unwrap_or_default(),
            enable_split_tunnel,
            split_tunnel_mode,
            split_tunnel_domains_file,
            exclude_tunnel_networks,
        });
        next_route_id = next_route_id.saturating_add(1);
    }
    out
}

/// Путь к исполняемому файлу плагина по строгому соглашению.
pub fn plugin_exec_path(name: &str) -> PathBuf {
    PathBuf::from(format!("{PLUGIN_EXEC_PREFIX}{name}"))
}

/// Путь к файлу подписи плагина.
pub fn plugin_sig_path(name: &str) -> PathBuf {
    PathBuf::from(format!("{PLUGIN_EXEC_PREFIX}{name}.minisig"))
}

/// Рабочий каталог плагина.
pub fn plugin_work_dir(name: &str) -> PathBuf {
    Path::new(PLUGIN_RUN_BASE).join(name)
}

/// Сокет плагина (создаётся самим плагином; путь передаётся в env).
pub fn plugin_socket_path(name: &str) -> PathBuf {
    plugin_work_dir(name).join(format!("{name}.sock"))
}

/// Путь к сгенерированному конфигу dnsd.
pub fn plugin_config_path(name: &str) -> PathBuf {
    plugin_work_dir(name).join("config.json")
}

/// Подготовить runtime-каталог плагина (0750) и, при наличии, записать config.json.
pub fn prepare_plugin_runtime(
    name: &str,
    dns_config: Option<&Value>,
    box_config: Option<&BoxPluginConfig>,
) -> io::Result<()> {
    let dir = plugin_work_dir(name);
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o750));
    }
    if name == "dnsd" {
        if let Some(cfg) = dns_config {
            fs::write(plugin_config_path(name), config_json_text(cfg))?;
        }
    }
    if name == "box" {
        if let Some(cfg) = box_config {
            write_secret_config(&plugin_config_path(name), &cfg.profile_json)?;
        }
    }
    Ok(())
}

/// Передать рабочий каталог dnsd и его `config.json` непривилегированному
/// пользователю. Базовый каталог должен быть проходимым (0755).
pub fn chown_runtime_in(base: &Path, name: &str, uid: u32, gid: u32) -> io::Result<()> {
    use crate::plugin_isolation;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    let dir = base.join(name);
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        fs::set_permissions(base, fs::Permissions::from_mode(0o755))?;
    }
    plugin_isolation::chown_path(&dir, uid, gid)?;
    let cfg_path = dir.join("config.json");
    if cfg_path.exists() {
        plugin_isolation::chown_path(&cfg_path, uid, gid)?;
    }
    Ok(())
}

/// Сериализация DNS-конфига с безопасным fallback-значением.
fn config_json_text(cfg: &Value) -> String {
    match serde_json::to_string(cfg) {
        Ok(text) => text,
        Err(_) => "{}".to_string(),
    }
}

/// Записать `config.json` для awg в указанном base-каталоге. Секретный файл
/// создаётся с режимом 0600 до появления имени и atomic rename.
pub fn prepare_awg_runtime_in(base: &Path, cfg: &AwgPluginConfig) -> io::Result<()> {
    let dir = base.join("awg");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750))?;
    }
    let text = match serde_json::to_string(cfg) {
        Ok(text) => text,
        Err(_) => "{}".to_string(),
    };
    write_secret_config(&dir.join("config.json"), &text)
}

/// Записать одноразовый `down`-конфиг для `plugin-awg` (удалить старый iface).
pub fn prepare_awg_down_runtime_in(base: &Path, iface: &str) -> io::Result<()> {
    let dir = base.join("awg");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750))?;
    }
    let quoted = serde_json::to_string(iface)?;
    let text = format!("{{\"down\":{quoted}}}");
    write_secret_config(&dir.join("config.json"), &text)
}

fn write_secret_config(path: &Path, text: &str) -> io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_file_name(format!("config.json.tmp.{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    io::Write::write_all(&mut file, text.as_bytes())?;
    io::Write::flush(&mut file)?;
    drop(file);
    fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Удалить сокет плагина после остановки (best-effort).
pub fn cleanup_plugin_socket(name: &str) {
    let _ = fs::remove_file(plugin_socket_path(name));
    let _ = fs::remove_file(plugin_ready_path(name));
}

/// Маркер готовности плагина (создаётся самим плагином через SDK).
pub fn plugin_ready_path(name: &str) -> PathBuf {
    PathBuf::from(format!("{}.ready", plugin_socket_path(name).display()))
}

/// Задержка перед перезапуском по числу последовательных неудач (0-based).
pub fn backoff_ms(failures: u32) -> u64 {
    let idx = failures as usize;
    if idx >= RESPAWN_BACKOFF_MS.len() {
        *RESPAWN_BACKOFF_MS.last().unwrap_or(&30_000)
    } else {
        RESPAWN_BACKOFF_MS[idx]
    }
}

/// Состояние одного резидентного плагина в супервизоре.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginState {
    Stopped,
    Starting,
    Running { pid: i32 },
    Backoff { failures: u32 },
    Stopping { pid: i32 },
    Degraded { failures: u32, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginEntry {
    pub name: String,
    pub state: PluginState,
    pub generation: u32,
}

impl PluginEntry {
    pub fn new(name: String, generation: u32) -> PluginEntry {
        PluginEntry {
            name,
            state: PluginState::Stopped,
            generation,
        }
    }
}

/// Какие плагины нужно запустить/остановить при переходе на новый план.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginDiff {
    pub start: Vec<String>,
    pub stop: Vec<String>,
}

/// Сравнить желаемый набор с текущим (по именам).
pub fn diff_plugins(current: &[String], desired: &[String]) -> PluginDiff {
    let mut start = Vec::new();
    let mut stop = Vec::new();
    for name in desired {
        if !current.iter().any(|n| n == name) {
            start.push(name.clone());
        }
    }
    for name in current {
        if !desired.iter().any(|n| n == name) {
            stop.push(name.clone());
        }
    }
    PluginDiff { start, stop }
}

/// Ограничить желаемый набор жёстким лимитом слотов, вернув принятые и
/// отвергнутые имена (отвергнутые помечаются degraded при применении).
pub fn limit_plugins(desired: &[String]) -> (Vec<String>, Vec<String>) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for name in desired {
        if accepted.len() < MAX_RESIDENT_PLUGINS {
            accepted.push(name.clone());
        } else {
            rejected.push(name.clone());
        }
    }
    (accepted, rejected)
}

/// Текущее число управляемых (не stopped после удаления из плана) плагинов.
pub fn managed_names(entries: &BTreeMap<String, PluginEntry>) -> Vec<String> {
    entries.keys().cloned().collect()
}

/// Есть ли хоть один деградированный плагин.
pub fn any_degraded(entries: &BTreeMap<String, PluginEntry>) -> bool {
    entries
        .values()
        .any(|e| matches!(e.state, PluginState::Degraded { .. }))
}

/// Переменные окружения для запуска плагина (минимальный набор).
pub fn plugin_env(name: &str, ctl_sock: &str, dns_sock: &str) -> Vec<(String, String)> {
    vec![
        ("HIAWAN_CTL_SOCK".to_string(), ctl_sock.to_string()),
        ("HIAWAN_DNS_SOCK".to_string(), dns_sock.to_string()),
        (
            "HIAWAN_PLUGIN_SOCK".to_string(),
            plugin_socket_path(name).to_string_lossy().to_string(),
        ),
        ("HIAWAN_PLUGIN_NAME".to_string(), name.to_string()),
    ]
}

/// Прочитать VmRSS (kB) из `/proc/<pid>/statm` (второе поле, в страницах).
/// Возвращает `None` при ошибке чтения/парсинга.
pub fn read_vmrss_kb(pid: i32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let resident_pages: u64 = text.split_whitespace().nth(1)?.parse().ok()?;
    let page_kb = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64) / 1024;
    Some(resident_pages.saturating_mul(page_kb.max(1)))
}

/// Доступная память хоста в байтах (`MemAvailable` из `/proc/meminfo`).
/// 0, если файл недоступен — caller трактует это как «лимит неизвестен».
pub fn available_memory_bytes() -> u64 {
    let Ok(text) = fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

/// Проверить превышение лимита RSS.
pub fn rss_over_limit(pid: i32, limit_kb: u64) -> bool {
    read_vmrss_kb(pid).map(|kb| kb > limit_kb).unwrap_or(false)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
#[path = "plugins/tests_box.rs"]
mod tests_box;
#[cfg(test)]
#[path = "plugins/tests_secret.rs"]
mod tests_secret;
