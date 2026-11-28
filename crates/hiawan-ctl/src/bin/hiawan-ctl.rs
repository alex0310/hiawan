#![forbid(unsafe_code)]
//! Исполняемый `hiawan-ctl` (§22/§24/§26). Вся логика — в библиотеке с
//! unit-тестами; здесь только тонкая системная обвязка: печать, UDS, `curl`
//! и запуск `tools/emu-check.sh`. `#[cfg(not(test))]` убирает glue из
//! instrumented test-сборки, чтобы coverage считал только проверяемую логику.

#[cfg(not(test))]
mod glue;

#[cfg(not(test))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Офлайн-команды идут через no_std-слой до запуска glue.
    if args.len() == 1
        && matches!(
            args[0].as_str(),
            "version" | "--version" | "spec-schema" | "emit-nft" | "--offline-help" | "-h"
        )
    {
        let argv: Vec<&str> = std::iter::once("hiawan-ctl")
            .chain(args.iter().map(String::as_str))
            .collect();
        let (code, lines) = hiawan_ctl::entry::main(&argv);
        for line in lines {
            println!("{line}");
        }
        std::process::exit(code);
    }
    match hiawan_ctl::cli::parse(&args) {
        Ok(cmd) => std::process::exit(glue::execute(cmd)),
        Err(err) => {
            eprintln!("hiawan-ctl: {err}");
            eprintln!("{}", hiawan_ctl::cli::usage());
            std::process::exit(2);
        }
    }
}
