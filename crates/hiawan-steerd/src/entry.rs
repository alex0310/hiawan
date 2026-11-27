//! Sans-I/O точка входа демона (§1/§3 ТЗ): офлайн-команды, не требующие
//! сокетов, файлов и прав root. Полный event loop пока живёт в `bin/daemon.rs`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hiawan_entry::{entry as dispatch, Runtime};

pub const VERSION: &str = concat!("hiawan-steerd ", env!("CARGO_PKG_VERSION"));
pub const USAGE: &str = "usage: hiawan-steerd [--version|--offline-help]";

/// Команды, которые можно выполнить до запуска libc/epoll/супервизора.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineCommand {
    Version,
    Help,
    Unknown(String),
}

pub fn parse(args: &[String]) -> OfflineCommand {
    match args.first().map(String::as_str) {
        Some("--version" | "-V") => OfflineCommand::Version,
        Some("--offline-help" | "-h") => OfflineCommand::Help,
        Some(other) => OfflineCommand::Unknown(other.to_string()),
        None => OfflineCommand::Unknown(String::new()),
    }
}

/// Офлайн-рантайм: только печать в буфер, без системных вызовов.
#[derive(Debug, Default)]
pub struct OfflineRuntime {
    pub output: Vec<String>,
}

impl Runtime for OfflineRuntime {
    fn run(&mut self, args: &[String]) -> i32 {
        match parse(args) {
            OfflineCommand::Version => {
                self.output.push(VERSION.to_string());
                0
            }
            OfflineCommand::Help => {
                self.output.push(USAGE.to_string());
                0
            }
            OfflineCommand::Unknown(_) => 2,
        }
    }
}

/// Точка входа в стиле `main(argc, argv)` без `std`.
pub fn main(argv: &[&str]) -> (i32, Vec<String>) {
    let mut runtime = OfflineRuntime::default();
    let code = dispatch(&mut runtime, argv);
    (code, runtime.output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_offline_commands() {
        let a = |s: &str| vec![s.to_string()];
        assert_eq!(parse(&a("--version")), OfflineCommand::Version);
        assert_eq!(parse(&a("-V")), OfflineCommand::Version);
        assert_eq!(parse(&a("--offline-help")), OfflineCommand::Help);
        assert_eq!(parse(&a("-h")), OfflineCommand::Help);
        assert!(matches!(parse(&a("other")), OfflineCommand::Unknown(_)));
        assert!(matches!(parse(&[]), OfflineCommand::Unknown(_)));
    }

    #[test]
    fn main_handles_offline_commands_without_side_effects() {
        let (code, out) = main(&["hiawan-steerd", "--version"]);
        assert_eq!(code, 0);
        assert_eq!(out, vec![VERSION]);
        let (code, out) = main(&["hiawan-steerd", "-h"]);
        assert_eq!(code, 0);
        assert_eq!(out, vec![USAGE]);
        let (code, out) = main(&["hiawan-steerd", "run"]);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let (code, _) = main(&[]);
        assert_eq!(code, 2);
    }
}
