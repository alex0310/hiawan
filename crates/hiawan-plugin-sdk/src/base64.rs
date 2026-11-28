//! Минимальный base64 без внешних зависимостей (std-only SDK).
//! Декодер принимает стандартный и URL-safe алфавит, пропускает пробелы и
//! `=` (паттерн, который уже использовали `plugin-fptn` и `plugin-dnsd`).

use std::string::String;
use std::vec::Vec;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn decode(input: &str) -> Result<Vec<u8>, String> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    for c in input.bytes() {
        let val = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return Err(format!("invalid base64 byte 0x{c:02x}")),
        };
        acc = (acc << 6) | val as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

/// Удобно для вызовов, где ошибка означает «не сертификат».
pub fn decode_opt(input: &str) -> Option<Vec<u8>> {
    decode(input).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_padding() {
        assert_eq!(encode(b""), "");
        assert_eq!(encode(b"M"), "TQ==");
        assert_eq!(encode(b"Ma"), "TWE=");
        assert_eq!(encode(b"Mac"), "TWFj");
        assert_eq!(decode("TQ==").unwrap(), b"M");
        assert_eq!(decode("TWE=").unwrap(), b"Ma");
        assert_eq!(decode("TWFj").unwrap(), b"Mac");
        assert_eq!(decode_opt("AQID").unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn accepts_url_safe_and_ignores_whitespace() {
        assert_eq!(decode("_-8=").unwrap(), vec![0xff, 0xef]);
        assert_eq!(decode("TQ==\n \r").unwrap(), b"M");
        assert_eq!(encode(&decode("_-8=").unwrap()), "/+8=");
    }

    #[test]
    fn rejects_invalid_bytes() {
        assert!(decode("!bad!").is_err());
        assert!(decode_opt("!bad!").is_none());
    }
}
