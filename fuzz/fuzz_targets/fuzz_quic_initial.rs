#![no_main]
//! Мутированные UDP-пакеты QUIC Initial / CRYPTO-фреймов.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = hiawan_core::dpi::parse_quic_initial(data);
});
