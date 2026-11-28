//! Распаковка `.hplugin` (gzip через `miniz_oxide`, §8 ТЗ).
//! Одна ответственность: безопасный разбор контейнера и лимит распакованных
//! байт. Подпись/SHA256 бандла проверяются отдельно в `catalog.rs`.

use alloc::vec::Vec;
use core::fmt;

pub const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
pub const DEFLATE_METHOD: u8 = 8;
pub const MAX_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HpluginError {
    BadMagic,
    BadMethod,
    BadFlags,
    Truncated,
    CorruptDeflate,
    SizeMismatch { got: usize, want: u32 },
    CrcMismatch { got: u32, want: u32 },
    TooLarge(usize),
}

impl fmt::Display for HpluginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HpluginError::BadMagic => write!(f, "hplugin: не gzip"),
            HpluginError::BadMethod => write!(f, "hplugin: неизвестный метод сжатия"),
            HpluginError::BadFlags => write!(f, "hplugin: неподдерживаемые флаги"),
            HpluginError::Truncated => write!(f, "hplugin: усечённый контейнер"),
            HpluginError::CorruptDeflate => write!(f, "hplugin: повреждённый deflate"),
            HpluginError::SizeMismatch { got, want } => {
                write!(f, "hplugin: размер {got} != {want}")
            }
            HpluginError::CrcMismatch { got, want } => {
                write!(f, "hplugin: CRC32 {got:08x} != {want:08x}")
            }
            HpluginError::TooLarge(n) => write!(f, "hplugin: лимит распаковки {n} байт"),
        }
    }
}

impl core::error::Error for HpluginError {}

/// CRC32 (IEEE) для проверки gzip-трейлера; без таблиц и внешних зависимостей.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Пропустить необязательные поля gzip-заголовка; вернуть смещение данных.
fn skip_header(data: &[u8]) -> Result<usize, HpluginError> {
    if data.len() < 10 {
        return Err(HpluginError::Truncated);
    }
    if data[..2] != GZIP_MAGIC {
        return Err(HpluginError::BadMagic);
    }
    if data[2] != DEFLATE_METHOD {
        return Err(HpluginError::BadMethod);
    }
    let flags = data[3];
    if flags & 0xe0 != 0 {
        return Err(HpluginError::BadFlags);
    }
    let mut pos = 10usize;
    if flags & 0x04 != 0 {
        if pos + 2 > data.len() {
            return Err(HpluginError::Truncated);
        }
        let extra = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos = pos.saturating_add(2).saturating_add(extra);
    }
    for bit in [0x08u8, 0x10u8] {
        if flags & bit != 0 {
            while pos < data.len() && data[pos] != 0 {
                pos += 1;
            }
            if pos >= data.len() {
                return Err(HpluginError::Truncated);
            }
            pos += 1;
        }
    }
    if flags & 0x02 != 0 {
        pos = pos.saturating_add(2);
    }
    if pos + 8 > data.len() {
        return Err(HpluginError::Truncated);
    }
    Ok(pos)
}

/// Распаковать gzip-бандл с жёстким лимитом `max_uncompressed_bytes`.
pub fn unpack(data: &[u8], max_uncompressed: usize) -> Result<Vec<u8>, HpluginError> {
    let start = skip_header(data)?;
    if max_uncompressed > MAX_UNCOMPRESSED_BYTES {
        return Err(HpluginError::TooLarge(max_uncompressed));
    }
    let body = &data[start..data.len() - 8];
    let out = match miniz_oxide::inflate::decompress_to_vec_with_limit(body, max_uncompressed) {
        Ok(v) => v,
        Err(_) => return Err(HpluginError::CorruptDeflate),
    };
    let trailer = &data[data.len() - 8..];
    let want_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let want_size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    if out.len() as u64 != want_size as u64 {
        return Err(HpluginError::SizeMismatch {
            got: out.len(),
            want: want_size,
        });
    }
    let got_crc = crc32(&out);
    if got_crc != want_crc {
        return Err(HpluginError::CrcMismatch {
            got: got_crc,
            want: want_crc,
        });
    }
    Ok(out)
}

/// Обёртка с эталонным лимитом — используется установщиком/каталогом.
pub fn unpack_default(data: &[u8]) -> Result<Vec<u8>, HpluginError> {
    unpack(data, MAX_UNCOMPRESSED_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gzip(payload: &[u8], name: Option<&str>) -> Vec<u8> {
        let flags = if name.is_some() { 0x08 } else { 0 };
        let mut out = vec![0x1f, 0x8b, 8, flags, 0, 0, 0, 0, 0, 255];
        if let Some(name) = name {
            out.extend_from_slice(name.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(payload, 6));
        out.extend_from_slice(&crc32(payload).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn roundtrip_and_names() {
        let payload = b"plugin-binary-payload";
        assert_eq!(unpack_default(&gzip(payload, None)).unwrap(), payload);
        assert_eq!(
            unpack_default(&gzip(payload, Some("plugin-box"))).unwrap(),
            payload
        );
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn rejects_bombs_and_bad_containers() {
        let payload = vec![0u8; 4096];
        let data = gzip(&payload, None);
        assert_eq!(
            unpack(&data, 128).unwrap_err(),
            HpluginError::CorruptDeflate
        );
        assert!(unpack(&data, MAX_UNCOMPRESSED_BYTES + 1).is_err());

        let mut magic = data.clone();
        magic[0] = 0;
        assert_eq!(unpack(&magic, 8192).unwrap_err(), HpluginError::BadMagic);
        let mut method = data.clone();
        method[2] = 9;
        assert_eq!(unpack(&method, 8192).unwrap_err(), HpluginError::BadMethod);
        assert_eq!(
            unpack(&data[..4], 8192).unwrap_err(),
            HpluginError::Truncated
        );

        let mut crc = data.clone();
        let n = crc.len();
        crc[n - 8] ^= 1;
        assert!(matches!(
            unpack(&crc, MAX_UNCOMPRESSED_BYTES),
            Err(HpluginError::CrcMismatch { .. })
        ));
        let mut size = data;
        let n = size.len();
        size[n - 4] ^= 1;
        assert!(matches!(
            unpack(&size, MAX_UNCOMPRESSED_BYTES),
            Err(HpluginError::SizeMismatch { .. })
        ));
    }
}
