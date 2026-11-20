//! Исполняемый `hiawan-steerd` (§20–§26). Вся логика — в библиотеке с
//! unit-тестами; здесь только epoll/timerfd/signalfd + сокеты.

#[cfg(not(test))]
mod daemon;

#[cfg(not(test))]
fn main() {
    std::process::exit(daemon::run());
}
