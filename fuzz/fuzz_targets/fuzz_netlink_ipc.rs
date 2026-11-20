#![no_main]
//! Случайные Netlink-атрибуты и DNS IPC-фреймы.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = hiawan_core::ipc::decode_genl_packet_event(data);
    let _ = hiawan_core::ipc::parse_nl_attrs(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = hiawan_core::ipc::decode_dns_event(text);
    }
});
