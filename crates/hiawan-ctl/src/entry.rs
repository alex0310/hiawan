//! Sans-I/O точка входа `hiawan-ctl` для офлайн-команд (§1/§3, §22 ТЗ).
//! Работает без std-сокетов/файлов: на входе `argv`, на выходе код и строки.
//! Сегодня вызывается из std-бинарника до запуска glue; после миграции
//! бинарника на `#![no_main]` останется основной логикой.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hiawan_entry::{entry as dispatch, Runtime};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const USAGE: &str = "usage: hiawan-ctl <command> [options]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfflineCommand {
    Version,
    Help,
    SpecSchema,
    EmitNft,
    Unknown(String),
}

pub fn parse(args: &[String]) -> OfflineCommand {
    match args.first().map(String::as_str) {
        Some("version" | "--version") => OfflineCommand::Version,
        Some("--offline-help" | "-h") => OfflineCommand::Help,
        Some("spec-schema") => OfflineCommand::SpecSchema,
        Some("emit-nft") => OfflineCommand::EmitNft,
        Some(other) => OfflineCommand::Unknown(other.to_string()),
        None => OfflineCommand::Unknown(String::new()),
    }
}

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
            OfflineCommand::SpecSchema => {
                self.output
                    .push(hiawan_core::spec::schema::schema().to_string());
                0
            }
            OfflineCommand::EmitNft => {
                self.output.push(hiawan_core::rules::render_nftables(
                    &hiawan_core::rules::DEFAULT_NFT,
                ));
                0
            }
            OfflineCommand::Unknown(_) => 2,
        }
    }
}

/// Точка входа в стиле `main(argc, argv)` без std.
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
        assert_eq!(parse(&a("version")), OfflineCommand::Version);
        assert_eq!(parse(&a("--version")), OfflineCommand::Version);
        assert_eq!(parse(&a("-h")), OfflineCommand::Help);
        assert_eq!(parse(&a("spec-schema")), OfflineCommand::SpecSchema);
        assert_eq!(parse(&a("emit-nft")), OfflineCommand::EmitNft);
        assert!(matches!(parse(&a("up")), OfflineCommand::Unknown(_)));
        assert!(matches!(parse(&[]), OfflineCommand::Unknown(_)));
    }

    #[test]
    fn offline_commands_produce_no_side_effects() {
        let (code, out) = main(&["hiawan-ctl", "version"]);
        assert_eq!(code, 0);
        assert_eq!(out, vec![VERSION]);
        let (code, out) = main(&["hiawan-ctl", "-h"]);
        assert_eq!(code, 0);
        assert_eq!(out, vec![USAGE]);
        let (code, out) = main(&["hiawan-ctl", "spec-schema"]);
        assert_eq!(code, 0);
        assert!(out[0].contains("\"version\""));
        let (code, out) = main(&["hiawan-ctl", "emit-nft"]);
        assert_eq!(code, 0);
        assert!(out[0].contains("inet hiawan"));
        let (code, out) = main(&["hiawan-ctl", "up"]);
        assert_eq!(code, 2);
        assert!(out.is_empty());
    }
}
