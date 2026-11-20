#![no_main]
//! Инвариант: любые байты (обрезанные заголовки, переполненные длины
//! extensions, некорректный UTF-8 в SNI) не вызывают panic/переполнения.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = hiawan_core::dpi::parse_tls_client_hello(data);
});
