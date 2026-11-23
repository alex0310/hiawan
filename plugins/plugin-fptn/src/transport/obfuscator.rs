use crate::time::now_timestamp;

pub const HEADER_SIZE: usize = 22;
const TYPE_APP: u8 = 0x17;
const MAJOR: u8 = 0x03;
const MINOR: u8 = 0x03;
const TIME_SHIFT_SECONDS: u32 = 120;
const MAX_CONTENT_LENGTH: u16 = 16384;
const MIN_PADDING: u16 = 4095;
const MAX_PADDING: u16 = 8192;

fn rand_bytes(out: &mut [u8]) {
    getrandom::getrandom(out).expect("getrandom failed");
}

fn rand_u16(min: u16, max: u16) -> u16 {
    let mut b = [0u8; 2];
    rand_bytes(&mut b);
    let r = u16::from_le_bytes(b) as u32;
    (min as u32 + r % (max as u32 - min as u32 + 1)) as u16
}

fn rand_u8() -> u8 {
    let mut b = [0u8; 1];
    rand_bytes(&mut b);
    b[0]
}

fn valid_timestamp(timestamp: u32) -> bool {
    let now = now_timestamp();
    timestamp <= now.wrapping_add(TIME_SHIFT_SECONDS)
        && timestamp.wrapping_add(TIME_SHIFT_SECONDS) >= now
}

/// FPTN `TlsObfuscator2`: wraps each outgoing byte chunk into a fake TLS
/// application-data record (`0x17 0x03 0x03`) with random padding and XOR.
pub struct Obfuscator {
    input: Vec<u8>,
}

impl Default for Obfuscator {
    fn default() -> Self {
        Self::new()
    }
}

impl Obfuscator {
    pub fn new() -> Self {
        Self { input: Vec::new() }
    }

    pub fn obfuscate(&self, data: &[u8]) -> Vec<u8> {
        let padding_length = rand_u16(MIN_PADDING, MAX_PADDING);
        let xor_key = rand_u8();

        let payload_length = data.len() as u16;
        let content_length = HEADER_SIZE as u32 - 5 + payload_length as u32 + padding_length as u32;

        let mut out = Vec::with_capacity(HEADER_SIZE + data.len() + padding_length as usize);
        out.push(TYPE_APP);
        out.push(MAJOR);
        out.push(MINOR);
        out.extend_from_slice(&(content_length as u16).to_be_bytes());
        let mut rnd = [0u8; 8];
        rand_bytes(&mut rnd);
        out.extend_from_slice(&rnd);
        out.extend_from_slice(&now_timestamp().to_be_bytes());
        out.push(xor_key);
        out.extend_from_slice(&payload_length.to_be_bytes());
        out.extend_from_slice(&padding_length.to_be_bytes());
        out.extend(data.iter().map(|b| b ^ xor_key));
        let mut padding = vec![0u8; padding_length as usize];
        rand_bytes(&mut padding);
        out.extend_from_slice(&padding);
        out
    }

    pub fn push(&mut self, data: &[u8]) {
        self.input.extend_from_slice(data);
    }

    pub fn has_pending(&self) -> bool {
        !self.input.is_empty()
    }

    /// Try to extract a single deobfuscated record from the internal buffer.
    /// Mirrors upstream `TlsObfuscator2::Deobfuscate` (single record per call).
    pub fn try_deobfuscate(&mut self) -> Option<Vec<u8>> {
        let mut search_offset = 0usize;
        let mut result = None;
        let mut consumed = 0usize;

        while self.input.len().saturating_sub(search_offset) >= HEADER_SIZE {
            let h = &self.input[search_offset..search_offset + HEADER_SIZE];
            let content_length = u16::from_be_bytes([h[3], h[4]]);
            let timestamp = u32::from_be_bytes([h[13], h[14], h[15], h[16]]);
            let xor_key = h[17];
            let payload_length = u16::from_be_bytes([h[18], h[19]]);
            let padding_length = u16::from_be_bytes([h[20], h[21]]);

            let looks_valid = h[0] == TYPE_APP && h[1] == MAJOR && h[2] == MINOR;
            if !looks_valid {
                search_offset += 1;
                continue;
            }
            let min_content =
                (HEADER_SIZE as u32 - 5) + payload_length as u32 + padding_length as u32;
            if !valid_timestamp(timestamp)
                || (content_length as u32) < min_content
                || content_length > MAX_CONTENT_LENGTH
            {
                search_offset += 1;
                continue;
            }

            let full_record_size = HEADER_SIZE + payload_length as usize + padding_length as usize;
            if self.input.len() - search_offset < full_record_size {
                break;
            }

            let start = search_offset + HEADER_SIZE;
            let payload = self.input[start..start + payload_length as usize]
                .iter()
                .map(|b| b ^ xor_key)
                .collect::<Vec<u8>>();
            result = Some(payload);
            consumed = search_offset + full_record_size;
            break;
        }

        if consumed > 0 {
            self.input.drain(..consumed);
        } else if search_offset > 0 {
            self.input.drain(..search_offset);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_empty() {
        let mut ob = Obfuscator::default();
        assert!(!ob.has_pending());
        assert!(ob.try_deobfuscate().is_none());
        ob.push(b"x");
        assert!(ob.has_pending());
    }

    #[test]
    fn roundtrip_one_record() {
        let ob = Obfuscator::new();
        let record = ob.obfuscate(b"hello world");
        assert_eq!(record[0], TYPE_APP);
        assert_eq!(record[1], MAJOR);
        assert_eq!(record[2], MINOR);

        let mut de = Obfuscator::new();
        de.push(&record);
        assert_eq!(de.try_deobfuscate().as_deref(), Some(&b"hello world"[..]));
        assert!(!de.has_pending());
    }

    #[test]
    fn roundtrip_split_across_pushes() {
        let ob = Obfuscator::new();
        let record = ob.obfuscate(b"fragmented payload");
        let mut de = Obfuscator::new();
        de.push(&record[..10]);
        assert!(de.try_deobfuscate().is_none());
        de.push(&record[10..]);
        assert_eq!(
            de.try_deobfuscate().as_deref(),
            Some(b"fragmented payload".as_slice())
        );
    }

    #[test]
    fn roundtrip_two_records() {
        let ob = Obfuscator::new();
        let mut de = Obfuscator::new();
        de.push(&ob.obfuscate(b"first"));
        de.push(&ob.obfuscate(b"second"));
        assert_eq!(de.try_deobfuscate().as_deref(), Some(b"first".as_slice()));
        assert_eq!(de.try_deobfuscate().as_deref(), Some(b"second".as_slice()));
    }

    #[test]
    fn empty_payload() {
        let ob = Obfuscator::new();
        let record = ob.obfuscate(b"");
        let mut de = Obfuscator::new();
        de.push(&record);
        assert_eq!(de.try_deobfuscate(), Some(Vec::new()));
    }

    /// Lock the header layout decoded from the C++ `TlsObfuscator2` struct.
    #[test]
    fn parses_known_record_layout() {
        let xor_key = 0xAA;
        let content_length = HEADER_SIZE as u32 - 5 + 5;

        let mut rec = Vec::new();
        rec.push(TYPE_APP);
        rec.push(MAJOR);
        rec.push(MINOR);
        rec.extend_from_slice(&(content_length as u16).to_be_bytes());
        rec.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        rec.extend_from_slice(&now_timestamp().to_be_bytes());
        rec.push(xor_key);
        rec.extend_from_slice(&5u16.to_be_bytes());
        rec.extend_from_slice(&0u16.to_be_bytes());
        rec.extend(b"hello".iter().map(|b| b ^ xor_key));
        assert_eq!(rec.len(), HEADER_SIZE + 5);

        let mut de = Obfuscator::new();
        de.push(&rec);
        assert_eq!(de.try_deobfuscate().as_deref(), Some(&b"hello"[..]));
    }
}
