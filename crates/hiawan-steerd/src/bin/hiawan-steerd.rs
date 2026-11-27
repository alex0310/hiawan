//! Исполняемый `hiawan-steerd` (§20–§26). Вся логика — в библиотеке с
//! unit-тестами; здесь только epoll/timerfd/signalfd + сокеты.
//! Офлайн-команды обрабатываются sans-I/O слоем `hiawan_steerd::entry`.

#[cfg(not(test))]
mod daemon;

#[cfg(not(test))]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 {
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, output) = hiawan_steerd::entry::main(&argv);
        if code == 0
            || matches!(
                args[1].as_str(),
                "--version" | "-V" | "--offline-help" | "-h"
            )
        {
            for line in output {
                println!("{line}");
            }
            std::process::exit(code);
        }
    }
    std::process::exit(daemon::run());
}
