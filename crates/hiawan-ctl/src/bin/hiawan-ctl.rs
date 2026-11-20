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
    match hiawan_ctl::cli::parse(&args) {
        Ok(cmd) => std::process::exit(glue::execute(cmd)),
        Err(err) => {
            eprintln!("hiawan-ctl: {err}");
            eprintln!("{}", hiawan_ctl::cli::usage());
            std::process::exit(2);
        }
    }
}
