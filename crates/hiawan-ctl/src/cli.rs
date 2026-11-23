//! Разбор аргументов `hiawan-ctl` (§22/§24/§26). Только чистая логика:
//! `argv` → `Command`, плюс детерминированный рендеринг текста/JSON.
//! Никаких syscalls, файлов и процессов — всё это остаётся в `bin/hiawan-ctl.rs`.

use std::fmt;
use std::string::{String, ToString};
use std::vec::Vec;

pub const DEFAULT_CTL_SOCKET: &str = "/run/hiawan/ctl.sock";
pub const DEFAULT_WARP_PROFILE: &str = "/etc/hiawan/warp.json";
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
            let action = match action.as_str() {
                "register" => WarpAction::Register,
                "up" => WarpAction::Up,
                "down" => WarpAction::Down,
                "status" => WarpAction::Status,
                "scan" => WarpAction::Scan,
                other => return Err(CliError::UnknownCommand(format!("warp {other}"))),
            };
            let profile = a
                .value("--profile")?
                .unwrap_or_else(|| DEFAULT_WARP_PROFILE.to_string());
            let license = a.value("--license")?;
            let obfuscation = a.flag("--obfuscation");
            let apply = a.flag("--apply");
            a.finish("warp")?;
            Command::Warp {
                action,
                profile,
                license,
                obfuscation,
                apply,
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
    "hiawan-ctl <emit-nft|emit-ip-rules|logs|apply|upstream|warp|emu|help|version> [options]\n  emit-nft [--route ID] [--check]    сгенерировать nftables (--check: nft -c -f -)\n  emit-ip-rules [--v4-table N] [--v6-table N]\n  logs [--min-level 0..3] [--limit N]\n  apply                               перечитать и применить спеку плагинов\n  upstream add <uri> [--spec P] [--detour ID] [--bootstrap IP] [--sni H] [--ipv4-only|--ipv6-only]\n  upstream refresh [--spec P] [--bootstrap IP] [--ipv4-only|--ipv6-only]\n  warp <register|up|down|status|scan> [--profile P] [--license K] [--obfuscation] [--apply]\n  emu <list|check|run|trace> [--profile ID] [--json] [-- <QEMU args>]\n  --json                              JSON в stdout (CI)\n  -s -S для QEMU передаются после `--` в `emu run`"
}

/// Одинарные кавычки для `sh -c`: тело JSON и URL не должны интерпретироваться.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// command line для внешнего `curl` (HTTP/TLS делегируется агенту, §24).
pub fn render_curl_command(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
) -> String {
    let mut parts = vec![
        "curl".to_string(),
        "-sS".to_string(),
        "-X".to_string(),
        method.to_string(),
        "-d".to_string(),
        shell_quote(body),
    ];
    for (key, value) in headers {
        parts.push("-H".to_string());
        parts.push(shell_quote(&format!("{key}: {value}")));
    }
    parts.push(shell_quote(url));
    parts.join(" ")
}

/// Команды снятия туннеля WARP (зеркало `render_interface_commands`).
pub fn render_warp_down_commands() -> Vec<String> {
    vec![
        format!("ip link del dev {}", crate::warp::WARP_IFACE),
        format!(
            "ip rule del fwmark 0x{:08x}/0x00ff0000 table {}",
            (crate::warp::WARP_ROUTE_ID as u32) << 16,
            crate::warp::WARP_TABLE_ID
        ),
    ]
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

#[cfg(test)]
mod tests;
