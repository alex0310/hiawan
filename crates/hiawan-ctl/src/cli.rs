//! Разбор аргументов `hiawan-ctl` (§22/§24/§26). Только чистая логика:
//! `argv` → `Command`, плюс детерминированный рендеринг текста/JSON.
//! Никаких syscalls, файлов и процессов — всё это остаётся в `bin/hiawan-ctl.rs`.

use std::fmt;
use std::string::{String, ToString};
use std::vec::Vec;

pub const DEFAULT_CTL_SOCKET: &str = "/run/hiawan/ctl.sock";
pub const DEFAULT_WARP_PROFILE: &str = "/etc/hiawan/warp.json";
/// Секретный профиль MASQUE (результат enroll): ключ P-256, SPKI сервера, токен.
pub const DEFAULT_MASQUE_PROFILE: &str = "/etc/hiawan/warp-masque.json";
pub const DEFAULT_SPEC_PATH: &str = "/etc/hiawan/spec.json";
pub const DEFAULT_EMU_PROFILES_DIR: &str = "emu/profiles";
pub const UART_LOG: &str = "emu/artifacts/uart.log";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarpAction {
    Register,
    Up,
    Down,
    Status,
    Scan,
    /// Один тик watchdog: проверка handshake/пробы, при необходимости roam/fail-open.
    Watchdog,
}

/// Подкоманды MASQUE-транспорта WARP (CONNECT-IP поверх HTTP/3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasqueAction {
    /// Включить MASQUE на уже зарегистрированном устройстве (PATCH /v0a4471).
    Register,
    /// Поднять TUN, маршруты и fw4-зону, запустить демон.
    Up,
    /// Опустить туннель и убрать маршруты/зону.
    Down,
    /// Проверить точку: handshake/CONNECT/эхо без TUN.
    Probe,
    /// Статус профиля без секретов.
    Status,
}

impl MasqueAction {
    pub fn parse(s: &str) -> Option<MasqueAction> {
        match s {
            "register" => Some(MasqueAction::Register),
            "up" => Some(MasqueAction::Up),
            "down" => Some(MasqueAction::Down),
            "probe" => Some(MasqueAction::Probe),
            "status" => Some(MasqueAction::Status),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmuAction {
    List,
    Check,
    Run,
    Trace,
}

impl EmuAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            EmuAction::List => "list",
            EmuAction::Check => "check",
            EmuAction::Run => "run",
            EmuAction::Trace => "trace",
        }
    }
    pub fn parse(s: &str) -> Option<EmuAction> {
        match s {
            "list" => Some(EmuAction::List),
            "check" => Some(EmuAction::Check),
            "run" => Some(EmuAction::Run),
            "trace" => Some(EmuAction::Trace),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    EmitNft {
        route_id: Option<u8>,
        /// Dry-run: проверить сгенерированный ruleset через `nft -c -f -`
        /// (выявляет ошибки синтаксиса и `Not supported` от ядра до применения).
        check: bool,
    },
    EmitIpRules {
        v4_table: u32,
        v6_table: u32,
    },
    Logs {
        min_level: u8,
        limit: usize,
    },
    /// Перечитать и применить спеку плагинов через control-сокет steerd.
    Apply,
    /// Добавить DNS upstream в spec.json (URI раскладывается в структурированные поля).
    UpstreamAdd {
        uri: String,
        spec: String,
        detour: Option<String>,
        bootstrap: Option<String>,
        sni: Option<String>,
        ipv4_only: bool,
        ipv6_only: bool,
    },
    /// Повторно резолвить и проверить upstream с origin_url.
    UpstreamRefresh {
        spec: String,
        bootstrap: Option<String>,
        ipv4_only: bool,
        ipv6_only: bool,
    },
    Warp {
        action: WarpAction,
        profile: String,
        license: Option<String>,
        obfuscation: bool,
        apply: bool,
        once: bool,
        interval_sec: u64,
        endpoint_ip: Option<String>,
    },
    /// MASQUE-транспорт WARP: `warp masque <register|up|down|probe|status>`.
    WarpMasque {
        action: MasqueAction,
        /// WARP-профиль (вход для register).
        profile: String,
        /// Секретный профиль MASQUE (0600).
        config: String,
        apply: bool,
        endpoint_ip: Option<String>,
        port: Option<u16>,
        timeout_sec: u64,
    },
    Emu {
        action: EmuAction,
        profile: Option<String>,
        json: bool,
        passthrough: Vec<String>,
    },
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    NoCommand,
    UnknownCommand(String),
    MissingArg(&'static str),
    BadNumber(String),
    BadLevel(String),
    ExtraArgs(String),
    EmuBadReport,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::NoCommand => write!(f, "нет команды; см. `hiawan-ctl help`"),
            CliError::UnknownCommand(s) => write!(f, "неизвестная команда: {s}"),
            CliError::MissingArg(name) => write!(f, "нет значения для {name}"),
            CliError::BadNumber(s) => write!(f, "некорректное число: {s}"),
            CliError::BadLevel(s) => write!(f, "уровень лога 0..3: {s}"),
            CliError::ExtraArgs(s) => write!(f, "лишние аргументы: {s}"),
            CliError::EmuBadReport => write!(f, "некорректный JSON-отчёт эмулятора"),
        }
    }
}

impl std::error::Error for CliError {}

fn num<T: std::str::FromStr>(s: &str) -> Result<T, CliError> {
    s.parse::<T>()
        .map_err(|_| CliError::BadNumber(s.to_string()))
}

/// Небольшой читатель флагов: флаги можно задавать в любом порядке.
struct Args {
    items: Vec<String>,
}

impl Args {
    fn new(rest: &[String]) -> Args {
        Args {
            items: rest.to_vec(),
        }
    }
    fn value(&mut self, name: &'static str) -> Result<Option<String>, CliError> {
        let Some(pos) = self.items.iter().position(|a| a == name) else {
            return Ok(None);
        };
        if pos + 1 >= self.items.len() {
            return Err(CliError::MissingArg(name));
        }
        let value = self.items.remove(pos + 1);
        self.items.remove(pos);
        Ok(Some(value))
    }
    fn flag(&mut self, name: &'static str) -> bool {
        let before = self.items.len();
        self.items.retain(|a| a != name);
        before != self.items.len()
    }
    fn take_first(&mut self) -> Option<String> {
        if self.items.is_empty() {
            None
        } else {
            Some(self.items.remove(0))
        }
    }
    fn tail(&mut self) -> Vec<String> {
        std::mem::take(&mut self.items)
    }
    fn finish(self, command: &str) -> Result<(), CliError> {
        if self.items.is_empty() {
            Ok(())
        } else {
            Err(CliError::ExtraArgs(format!(
                "{command} {}",
                self.items.join(" ")
            )))
        }
    }
}

/// Разбор `argv` без имени программы. `--json` — глобальный флаг (убирается
/// откуда угодно), `--` в `emu` отделяет аргументы для QEMU (`-s -S` и т.п.).
pub fn parse(argv: &[String]) -> Result<Command, CliError> {
    let json = argv.iter().any(|a| a == "--json");
    let words: Vec<String> = argv
        .iter()
        .filter(|a| a.as_str() != "--json")
        .cloned()
        .collect();
    let cmd = words.first().cloned().ok_or(CliError::NoCommand)?;
    let mut a = Args::new(&words[1..]);
    let command = match cmd.as_str() {
        "emit-nft" => {
            let route = a.value("--route")?.map(|s| num::<u8>(&s)).transpose()?;
            let check = a.flag("--check");
            a.finish("emit-nft")?;
            Command::EmitNft {
                route_id: route,
                check,
            }
        }
        "emit-ip-rules" => {
            let v4 = a
                .value("--v4-table")?
                .map(|s| num::<u32>(&s))
                .transpose()?
                .unwrap_or(101);
            let v6 = a
                .value("--v6-table")?
                .map(|s| num::<u32>(&s))
                .transpose()?
                .unwrap_or(101);
            a.finish("emit-ip-rules")?;
            Command::EmitIpRules {
                v4_table: v4,
                v6_table: v6,
            }
        }
        "logs" => {
            let level = a
                .value("--min-level")?
                .map(|s| num::<u8>(&s))
                .transpose()?
                .unwrap_or(2);
            if level > 3 {
                return Err(CliError::BadLevel(level.to_string()));
            }
            let limit = a
                .value("--limit")?
                .map(|s| num::<usize>(&s))
                .transpose()?
                .unwrap_or(100);
            a.finish("logs")?;
            Command::Logs {
                min_level: level,
                limit,
            }
        }
        "apply" => {
            a.finish("apply")?;
            Command::Apply
        }
        "upstream" => {
            let sub = a
                .take_first()
                .ok_or(CliError::MissingArg("upstream <action>"))?;
            match sub.as_str() {
                "add" => {
                    let uri = a
                        .take_first()
                        .ok_or(CliError::MissingArg("upstream add <uri>"))?;
                    let spec = a
                        .value("--spec")?
                        .unwrap_or_else(|| DEFAULT_SPEC_PATH.to_string());
                    let detour = a.value("--detour")?;
                    let bootstrap = a.value("--bootstrap")?;
                    let sni = a.value("--sni")?;
                    let ipv4_only = a.flag("--ipv4-only");
                    let ipv6_only = a.flag("--ipv6-only");
                    a.finish("upstream add")?;
                    Command::UpstreamAdd {
                        uri,
                        spec,
                        detour,
                        bootstrap,
                        sni,
                        ipv4_only,
                        ipv6_only,
                    }
                }
                "refresh" => {
                    let spec = a
                        .value("--spec")?
                        .unwrap_or_else(|| DEFAULT_SPEC_PATH.to_string());
                    let bootstrap = a.value("--bootstrap")?;
                    let ipv4_only = a.flag("--ipv4-only");
                    let ipv6_only = a.flag("--ipv6-only");
                    a.finish("upstream refresh")?;
                    Command::UpstreamRefresh {
                        spec,
                        bootstrap,
                        ipv4_only,
                        ipv6_only,
                    }
                }
                other => {
                    return Err(CliError::UnknownCommand(format!("upstream {other}")));
                }
            }
        }
        "warp" => {
            let action = a
                .take_first()
                .ok_or(CliError::MissingArg("warp <action>"))?;
            if action == "masque" {
                let sub = a
                    .take_first()
                    .ok_or(CliError::MissingArg("warp masque <action>"))?;
                let maction = MasqueAction::parse(&sub)
                    .ok_or_else(|| CliError::UnknownCommand(format!("warp masque {sub}")))?;
                let profile = a
                    .value("--profile")?
                    .unwrap_or_else(|| DEFAULT_WARP_PROFILE.to_string());
                let config = a
                    .value("--config")?
                    .unwrap_or_else(|| DEFAULT_MASQUE_PROFILE.to_string());
                let apply = a.flag("--apply");
                let endpoint_ip = a.value("--endpoint-ip")?;
                let port = a.value("--port")?.map(|s| num::<u16>(&s)).transpose()?;
                let timeout_sec = a
                    .value("--timeout")?
                    .map(|s| num::<u64>(&s))
                    .transpose()?
                    .unwrap_or(10);
                a.finish("warp masque")?;
                return Ok(Command::WarpMasque {
                    action: maction,
                    profile,
                    config,
                    apply,
                    endpoint_ip,
                    port,
                    timeout_sec,
                });
            }
            let action = match action.as_str() {
                "register" => WarpAction::Register,
                "up" => WarpAction::Up,
                "down" => WarpAction::Down,
                "status" => WarpAction::Status,
                "scan" => WarpAction::Scan,
                "watchdog" => WarpAction::Watchdog,
                other => return Err(CliError::UnknownCommand(format!("warp {other}"))),
            };
            let profile = a
                .value("--profile")?
                .unwrap_or_else(|| DEFAULT_WARP_PROFILE.to_string());
            let license = a.value("--license")?;
            let obfuscation = a.flag("--obfuscation");
            let apply = a.flag("--apply");
            let once = a.flag("--once");
            let interval_sec = a
                .value("--interval")?
                .map(|s| num::<u64>(&s))
                .transpose()?
                .unwrap_or(30);
            let endpoint_ip = a.value("--endpoint-ip")?;
            a.finish("warp")?;
            Command::Warp {
                action,
                profile,
                license,
                obfuscation,
                apply,
                once,
                interval_sec,
                endpoint_ip,
            }
        }
        "emu" => {
            let sub = a.take_first().ok_or(CliError::MissingArg("emu <action>"))?;
            let action = EmuAction::parse(&sub)
                .ok_or_else(|| CliError::UnknownCommand(format!("emu {sub}")))?;
            let profile = a.value("--profile")?;
            let mut passthrough = a.tail();
            if passthrough.first().is_some_and(|s| s == "--") {
                passthrough.remove(0);
            }
            a.finish("emu")?;
            Command::Emu {
                action,
                profile,
                json,
                passthrough,
            }
        }
        "help" | "--help" | "-h" => Command::Help,
        "version" | "--version" => Command::Version,
        other => return Err(CliError::UnknownCommand(other.to_string())),
    };
    Ok(command)
}

pub fn usage() -> &'static str {
    "hiawan-ctl <emit-nft|emit-ip-rules|logs|apply|upstream|warp|emu|help|version> [options]\n  emit-nft [--route ID] [--check]    сгенерировать nftables (--check: nft -c -f -)\n  emit-ip-rules [--v4-table N] [--v6-table N]\n  logs [--min-level 0..3] [--limit N]\n  apply                               перечитать и применить спеку плагинов\n  upstream add <uri> [--spec P] [--detour ID] [--bootstrap IP] [--sni H] [--ipv4-only|--ipv6-only]\n  upstream refresh [--spec P] [--bootstrap IP] [--ipv4-only|--ipv6-only]\n  warp <register|up|down|status|scan|watchdog> [--profile P] [--license K] [--obfuscation] [--apply] [--once] [--interval SEC] [--endpoint-ip IP]\n  warp masque <register|up|down|probe|status> [--profile W.json] [--config MQ.json] [--apply] [--endpoint-ip IP] [--port N] [--timeout SEC]\n  emu <list|check|run|trace> [--profile ID] [--json] [-- <QEMU args>]\n  --json                              JSON в stdout (CI)\n  -s -S для QEMU передаются после `--` в `emu run`"
}

/// Команды снятия туннеля WARP: делегируем в `warp::render_warp_down_commands`,
/// чтобы не дублировать логику очистки nft/ip rule/ключа.
pub fn render_warp_down_commands() -> Vec<String> {
    crate::warp::render_warp_down_commands(None)
}

/// Имя профиля из имени файла `emu/profiles/<id>.json`.
pub fn profile_id_from_filename(name: &str) -> Option<String> {
    let stem = name.strip_suffix(".json")?;
    if stem.is_empty() || stem.contains('/') {
        return None;
    }
    Some(stem.to_string())
}

pub fn render_emu_list(profiles: &[String], json: bool) -> String {
    if json {
        serde_json::to_string(profiles).unwrap_or_default()
    } else {
        profiles.join("\n")
    }
}

pub fn render_emu_trace(text: &str, json: bool) -> String {
    if json {
        serde_json::json!({ "uart_log": UART_LOG, "text": text }).to_string()
    } else {
        text.to_string()
    }
}

/// Последняя JSON-строка в выводе `tools/emu-check.sh` (§26): structured report
/// в stdout, всё остальное — UART/console лог в stderr.
pub fn emu_report_line(output: &str) -> Option<&str> {
    output
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{') && line.contains("\"profile\""))
}

/// exit-code для CI из отчёта: 0 только при `ok == true` (запрет «skipped/OK»).
pub fn emu_exit_code(report_line: &str) -> Result<i32, CliError> {
    let v: serde_json::Value =
        serde_json::from_str(report_line).map_err(|_| CliError::EmuBadReport)?;
    let ok = v
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .ok_or(CliError::EmuBadReport)?;
    Ok(if ok { 0 } else { 1 })
}

mod curl;
pub use curl::*;

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "cli/tests_masque.rs"]
mod tests_masque;
