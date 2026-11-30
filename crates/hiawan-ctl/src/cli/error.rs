//! Ошибки разбора аргументов CLI.

use alloc::string::String;
use core::fmt;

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

impl core::error::Error for CliError {}
