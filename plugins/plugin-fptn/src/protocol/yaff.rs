//! Minimal YAFF (Yet another Flat Format) serializer.
//!
//! This reimplements only the subset of the YAFF wire format used by the FPTN
//! protocol: flat messages with the "sized / implicit-presence" size mask,
//! `String` (length-prefixed byte arrays) and `Array<Offset<String>>`.
//!
//! The encoder builds the output right-to-left exactly like the reference C++
//! implementation (`yaff::DualBuffer`), which stores bytes at decreasing
//! addresses. Here we accumulate the *reversed* output in a `Vec` (front of the
//! output is appended last), so "offsets" are measured from the end of the
//! buffer, matching `yaff::Offset` semantics.

/// `FPTN_PROTOBUF_PROTOCOL_VERSION` from the upstream CMakeLists.
pub const PROTOCOL_VERSION: i32 = 1;

#[allow(dead_code)]
pub const MSG_ERROR: i32 = 0;
pub const MSG_IP_PACKET: i32 = 1;
pub const MSG_IP_ASSIGNMENT: i32 = 2;
pub const MSG_BATCH_IP_PACKET: i32 = 3;

// Field flat offsets (from the generated `protocol.yaff.h`). The array contains
// one entry per field plus a trailing entry equal to the total inline size.
const MSG_OFFSETS: [u16; 7] = [0, 4, 8, 12, 16, 20, 24];
const IP_PACKET_OFFSETS: [u16; 3] = [0, 4, 8];
const IP_ASSIGNMENT_OFFSETS: [u16; 3] = [0, 4, 8];
const BATCH_OFFSETS: [u16; 2] = [0, 4];

/// Reversed output buffer. `rev[0]` is the last byte of the final output.
#[derive(Default)]
struct Buf {
    rev: Vec<u8>,
}

impl Buf {
    fn new() -> Self {
        Buf { rev: Vec::new() }
    }

    /// Number of bytes written so far; also the "offset from the end" of the
    /// front of the output.
    fn size(&self) -> usize {
        self.rev.len()
    }

    /// Prepend `bytes` to the output (in order).
    fn push(&mut self, bytes: &[u8]) {
        self.rev.extend(bytes.iter().rev());
    }

    /// Finish the frame: prepend the 4-byte root offset and return the output.
    fn finish(self, root_end: usize) -> Vec<u8> {
        let mut buf = self;
        let root = (buf.size() + 4 - root_end) as u32;
        buf.push(&root.to_le_bytes());
        buf.rev.into_iter().rev().collect()
    }
}

enum Field {
    Scalar { id: u16, value: i32, default: i32 },
    Offset { id: u16, off: usize },
}

impl Field {
    fn id(&self) -> u16 {
        match self {
            Field::Scalar { id, .. } => *id,
            Field::Offset { id, .. } => *id,
        }
    }
}

#[inline]
fn put_u32(dst: &mut [u8], v: u32) {
    dst[..4].copy_from_slice(&v.to_le_bytes());
}

/// `CalculateCorrection` from the reference implementation.
#[inline]
fn correction(size: usize) -> u8 {
    (size > 0) as u8 + (size > 1) as u8 + (size > 4) as u8
}

/// Serialize a flat message whose fields are given in declaration-reverse
/// order (highest id first), mirroring the generated `add_*` call order.
///
/// Returns the offset of the message start (from the end of the buffer).
fn serialize_flat(buf: &mut Buf, offsets: &[u16], fields: &[Field]) -> usize {
    // Find the first field that is actually written; it determines the message
    // extent (fields are written in strictly decreasing id order).
    let first = fields
        .iter()
        .find(|f| match f {
            Field::Offset { off, .. } => *off != 0,
            Field::Scalar { .. } => true,
        })
        .expect("flat message must have at least one written field");

    let first_id = first.id();
    let data_size = 2 + offsets[(first_id - 1) as usize] as usize + 4;
    let start = buf.size();
    let end = start + data_size;
    let max_id = first_id + 1;

    let mut payload = vec![0u8; data_size];
    for f in fields {
        match f {
            Field::Scalar { id, value, default } => {
                let off = 2 + offsets[(*id - 1) as usize] as usize;
                put_u32(&mut payload[off..], (*value ^ *default) as u32);
            }
            Field::Offset { id, off } => {
                if *off != 0 {
                    let rel = (end - *off) as u32;
                    let pos = 2 + offsets[(*id - 1) as usize] as usize;
                    put_u32(&mut payload[pos..], rel);
                }
            }
        }
    }

    // Typed limit: flat layout bit + sized flag; explicit-presence bit is never
    // set for the messages we emit (no scalar equals its default).
    let typed_limit = ((max_id) << 2) | 0x8000 | (1 << 1);
    payload[..2].copy_from_slice(&typed_limit.to_le_bytes());

    buf.push(&payload);

    // Size mask, computed over the whole schema then truncated to `max_id`.
    let count = offsets.len();
    let full_len = (((count - 1) * 2) + 7) >> 3;
    let mut mask = vec![0u8; full_len.max(1)];
    for i in 0..count - 1 {
        let size = offsets[i + 1] as usize - offsets[i] as usize;
        let code = correction(size);
        let bit = i * 2;
        mask[bit >> 3] |= code << (bit & 7);
    }

    let bits = (max_id as usize - 1) * 2;
    let meta_size = (bits + 7) >> 3;
    let mut mask_out = vec![0u8; meta_size];
    let tail_bits = bits - ((meta_size - 1) * 8);
    let tail_mask = if tail_bits >= 8 {
        0xffu8
    } else {
        (1u16 << tail_bits) as u8 - 1
    };
    for j in 0..meta_size {
        let byte = if j + 1 < meta_size {
            mask[j]
        } else {
            mask[j] & tail_mask
        };
        mask_out[meta_size - 1 - j] = byte;
    }
    buf.push(&mask_out);

    end
}

/// Serialize a YAFF `String`: `[u32 len][bytes][0x00]`.
fn serialize_string(buf: &mut Buf, data: &[u8]) -> usize {
    buf.push(&[0u8]);
    buf.push(data);
    buf.push(&(data.len() as u32).to_le_bytes());
    buf.size()
}

/// Serialize a YAFF `Array<InternalOffset<String>>`, given the offsets of the
/// already-serialized string elements.
fn serialize_offset_array(buf: &mut Buf, elems: &[usize]) -> usize {
    if elems.is_empty() {
        return 0;
    }
    let start = buf.size();
    let object_start = start + elems.len() * 4;
    for &elem in elems.iter().rev() {
        buf.push(&((object_start - elem) as u32).to_le_bytes());
    }
    buf.push(&(elems.len() as u32).to_le_bytes());
    buf.size()
}

/// Serialize a top-level `Message` carrying a serialized `IPPacket` (the inner
/// per-packet message used inside a batch).
pub fn serialize_ip_packet_message(payload: &[u8], padding_data: Option<&[u8]>) -> Vec<u8> {
    let mut buf = Buf::new();

    let payload_off = serialize_string(&mut buf, payload);
    let pad_off = match padding_data {
        Some(p) => serialize_string(&mut buf, p),
        None => 0,
    };

    // IPPacket { payload=1, padding_data=2 }, serialized high-id first.
    let packet = serialize_flat(
        &mut buf,
        &IP_PACKET_OFFSETS,
        &[
            Field::Offset {
                id: 2,
                off: pad_off,
            },
            Field::Offset {
                id: 1,
                off: payload_off,
            },
        ],
    );

    // Message { protocol_version=1, msg_type=2, error=3, packet=4,
    //           ip_addresses=5, batch=6 }, written highest-id first.
    let msg = serialize_flat(
        &mut buf,
        &MSG_OFFSETS,
        &[
            Field::Offset { id: 6, off: 0 },
            Field::Offset { id: 5, off: 0 },
            Field::Offset { id: 4, off: packet },
            Field::Offset { id: 3, off: 0 },
            Field::Scalar {
                id: 2,
                value: MSG_IP_PACKET,
                default: 0,
            },
            Field::Scalar {
                id: 1,
                value: PROTOCOL_VERSION,
                default: 0,
            },
        ],
    );

    buf.finish(msg)
}

/// Serialize a top-level `Message` carrying an `IPAssignment`.
pub fn serialize_ip_assignment_message(ipv4: &[u8], ipv6: &[u8]) -> Vec<u8> {
    let mut buf = Buf::new();

    let ipv4_off = serialize_string(&mut buf, ipv4);
    let ipv6_off = serialize_string(&mut buf, ipv6);

    let assignment = serialize_flat(
        &mut buf,
        &IP_ASSIGNMENT_OFFSETS,
        &[
            Field::Offset {
                id: 2,
                off: ipv6_off,
            },
            Field::Offset {
                id: 1,
                off: ipv4_off,
            },
        ],
    );

    let msg = serialize_flat(
        &mut buf,
        &MSG_OFFSETS,
        &[
            Field::Offset { id: 6, off: 0 },
            Field::Offset {
                id: 5,
                off: assignment,
            },
            Field::Offset { id: 4, off: 0 },
            Field::Offset { id: 3, off: 0 },
            Field::Scalar {
                id: 2,
                value: MSG_IP_ASSIGNMENT,
                default: 0,
            },
            Field::Scalar {
                id: 1,
                value: PROTOCOL_VERSION,
                default: 0,
            },
        ],
    );

    buf.finish(msg)
}

/// A decoded incoming FPTN message.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// Batch of raw IP packets (the payloads of the inner `IPPacket`s).
    Batch(Vec<Vec<u8>>),
    /// A single raw IP packet (top-level `msg_type = MSG_IP_PACKET`).
    IpPacket(Vec<u8>),
    /// Assigned addresses handed out during the handshake.
    IpAssignment { ipv4: Vec<u8>, ipv6: Vec<u8> },
    /// Server-reported error.
    Error { error_type: i32, message: String },
}

#[inline]
fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let b = data.get(off..end)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let b = data.get(off..end)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Reads a flat message: `[u16 typed_limit][fields...]`.
struct FlatReader<'a> {
    msg: &'a [u8],
    max_id: u16,
}

impl<'a> FlatReader<'a> {
    fn new(msg: &'a [u8]) -> Option<Self> {
        let typed_limit = read_u16(msg, 0)?;
        // Only the flat layout is accepted (matches the upstream validator).
        if typed_limit & 0x8000 == 0 {
            return None;
        }
        let max_id = (typed_limit >> 2) & 0x1fff;
        Some(FlatReader { msg, max_id })
    }

    /// Reads a scalar field (XOR-ed with `default`), or `default` when absent.
    fn scalar(&self, id: u16, offset: u16, default: i32) -> Option<i32> {
        if id >= self.max_id {
            return Some(default);
        }
        let raw = read_u32(self.msg, 2 + offset as usize)?;
        Some((raw ^ default as u32) as i32)
    }

    /// Reads a length/offset field and returns the nested slice it points to,
    /// relative to the message start.
    fn nested(&self, id: u16, offset: u16) -> Option<&'a [u8]> {
        if id >= self.max_id {
            return None;
        }
        let pointer = read_u32(self.msg, 2 + offset as usize)? as usize;
        if pointer == 0 {
            return None;
        }
        self.msg.get(pointer..)
    }
}

/// Decodes a YAFF `String` (`[u32 len][bytes]`).
fn parse_string(data: &[u8]) -> Option<&[u8]> {
    let len = read_u32(data, 0)? as usize;
    data.get(4..4 + len)
}

/// Decodes a YAFF `Array<Offset<String>>` into the string blobs.
fn parse_offset_array(data: &[u8]) -> Option<Vec<&[u8]>> {
    let count = read_u32(data, 0)? as usize;
    let mut out = Vec::with_capacity(count.min(1024));
    for i in 0..count {
        let pointer = read_u32(data, 4 + i * 4)? as usize;
        let elem = data.get(4 + pointer..)?;
        out.push(parse_string(elem)?);
    }
    Some(out)
}

/// Extracts the IP payload from a serialized inner `Message{packet=...}` blob.
fn parse_inner_payload(blob: &[u8]) -> Option<Vec<u8>> {
    let root = read_u32(blob, 0)? as usize;
    let msg = blob.get(root..)?;
    let reader = FlatReader::new(msg)?;
    if reader.scalar(2, 4, 0)? != MSG_IP_PACKET {
        return None;
    }
    let packet = reader.nested(4, 12)?;
    let packet = FlatReader::new(packet)?;
    let payload = packet.nested(1, 0)?;
    Some(parse_string(payload)?.to_vec())
}

/// Parses a full FPTN frame into a higher-level [`Incoming`] message.
pub fn parse_message(data: &[u8]) -> Option<Incoming> {
    let root = read_u32(data, 0)? as usize;
    let msg = data.get(root..)?;
    let reader = FlatReader::new(msg)?;

    match reader.scalar(2, 4, 0)? {
        MSG_BATCH_IP_PACKET => {
            let batch = reader.nested(6, 20)?;
            let batch = FlatReader::new(batch)?;
            let array = batch.nested(1, 0)?;
            let blobs = parse_offset_array(array)?;
            let payloads = blobs.into_iter().filter_map(parse_inner_payload).collect();
            Some(Incoming::Batch(payloads))
        }
        MSG_IP_ASSIGNMENT => {
            let assignment = reader.nested(5, 16)?;
            let assignment = FlatReader::new(assignment)?;
            let ipv4 = parse_string(assignment.nested(1, 0)?)?.to_vec();
            let ipv6 = parse_string(assignment.nested(2, 4)?)?.to_vec();
            Some(Incoming::IpAssignment { ipv4, ipv6 })
        }
        MSG_ERROR => {
            let err = reader.nested(3, 8)?;
            let err = FlatReader::new(err)?;
            let error_type = err.scalar(1, 0, 0)?;
            let message = match err.nested(2, 4) {
                Some(s) => String::from_utf8_lossy(parse_string(s)?).into_owned(),
                None => String::new(),
            };
            Some(Incoming::Error {
                error_type,
                message,
            })
        }
        MSG_IP_PACKET => {
            let packet = reader.nested(4, 12)?;
            let packet = FlatReader::new(packet)?;
            let payload = packet.nested(1, 0)?;
            Some(Incoming::IpPacket(parse_string(payload)?.to_vec()))
        }
        _ => None,
    }
}

/// Serialize a top-level `Message` carrying a batch of IP packets.
///
/// Each `payload` is wrapped in its own `IPPacket` message and the resulting
/// blobs are embedded as byte strings in a `BatchIPPacket`.
pub fn serialize_batch_message(packets: &[IpPacketData<'_>]) -> Option<Vec<u8>> {
    if packets.is_empty() {
        return None;
    }

    let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(packets.len());
    for p in packets {
        if p.payload.is_empty() {
            continue;
        }
        blobs.push(serialize_ip_packet_message(p.payload, p.padding_data));
    }
    if blobs.is_empty() {
        return None;
    }

    let mut buf = Buf::new();
    let mut elems: Vec<usize> = Vec::with_capacity(blobs.len());
    for b in &blobs {
        elems.push(serialize_string(&mut buf, b));
    }
    let array = serialize_offset_array(&mut buf, &elems);

    let batch = serialize_flat(
        &mut buf,
        &BATCH_OFFSETS,
        &[Field::Offset { id: 1, off: array }],
    );

    let msg = serialize_flat(
        &mut buf,
        &MSG_OFFSETS,
        &[
            Field::Offset { id: 6, off: batch },
            Field::Offset { id: 5, off: 0 },
            Field::Offset { id: 4, off: 0 },
            Field::Offset { id: 3, off: 0 },
            Field::Scalar {
                id: 2,
                value: MSG_BATCH_IP_PACKET,
                default: 0,
            },
            Field::Scalar {
                id: 1,
                value: PROTOCOL_VERSION,
                default: 0,
            },
        ],
    );

    Some(buf.finish(msg))
}

/// Input for [`serialize_batch_message`].
pub struct IpPacketData<'a> {
    pub payload: &'a [u8],
    pub padding_data: Option<&'a [u8]>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let cleaned: String = s.split_whitespace().collect();
        (0..cleaned.len() / 2)
            .map(|i| u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    // Golden vectors produced by the reference C++ YAFF library (see gen.cpp).

    #[test]
    fn ip_assignment_matches_reference() {
        let ipv4 = [0x0a, 0x00, 0x00, 0x02];
        let ipv6 = [
            0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x02,
        ];
        let got = serialize_ip_assignment_message(&ipv4, &ipv6);
        let want = hex(
            "06 00 00 00 02 aa 1a 80 01 00 00 00 02 00 00 00 00 00 00 00 00 00 00 00 \
             17 00 00 00 0a 0e 80 1f 00 00 00 0a 00 00 00 10 00 00 00 fd 00 00 00 \
             00 00 00 00 00 00 00 00 00 00 00 02 00 04 00 00 00 0a 00 00 02 00",
        );
        assert_eq!(got, want);
    }

    #[test]
    fn inner_ip_packet_matches_reference() {
        let got = serialize_ip_packet_message(b"hello", None);
        let want = hex(
            "05 00 00 00 aa 16 80 01 00 00 00 01 00 00 00 00 00 00 00 13 00 00 00 \
             02 0a 80 06 00 00 00 05 00 00 00 68 65 6c 6c 6f 00",
        );
        assert_eq!(got, want);
    }

    #[test]
    fn batch_single_packet_matches_reference() {
        let packets = [IpPacketData {
            payload: b"hello",
            padding_data: None,
        }];
        let got = serialize_batch_message(&packets).unwrap();
        let want = hex(
            "06 00 00 00 0a aa 1e 80 01 00 00 00 03 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 1b 00 00 00 02 0a 80 06 00 00 00 01 00 00 00 04 00 00 00 \
             28 00 00 00 05 00 00 00 aa 16 80 01 00 00 00 01 00 00 00 00 00 00 00 \
             13 00 00 00 02 0a 80 06 00 00 00 05 00 00 00 68 65 6c 6c 6f 00 00",
        );
        assert_eq!(got, want);
    }

    #[test]
    fn batch_two_packets_matches_reference() {
        let packets = [
            IpPacketData {
                payload: b"hello",
                padding_data: None,
            },
            IpPacketData {
                payload: b"world!!",
                padding_data: None,
            },
        ];
        let got = serialize_batch_message(&packets).unwrap();
        let want = hex(
            "06 00 00 00 0a aa 1e 80 01 00 00 00 03 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 1b 00 00 00 02 0a 80 06 00 00 00 02 00 00 00 37 00 00 00 \
             08 00 00 00 2a 00 00 00 05 00 00 00 aa 16 80 01 00 00 00 01 00 00 00 \
             00 00 00 00 13 00 00 00 02 0a 80 06 00 00 00 07 00 00 00 77 6f 72 6c \
             64 21 21 00 00 28 00 00 00 05 00 00 00 aa 16 80 01 00 00 00 01 00 00 \
             00 00 00 00 00 13 00 00 00 02 0a 80 06 00 00 00 05 00 00 00 68 65 6c \
             6c 6f 00 00",
        );
        assert_eq!(got, want);
    }

    #[test]
    fn parse_assignment_matches_reference() {
        let ipv4 = [0x0a, 0x00, 0x00, 0x02];
        let ipv6 = [
            0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x02,
        ];
        let frame = hex(
            "06 00 00 00 02 aa 1a 80 01 00 00 00 02 00 00 00 00 00 00 00 00 00 00 00 \
             17 00 00 00 0a 0e 80 1f 00 00 00 0a 00 00 00 10 00 00 00 fd 00 00 00 \
             00 00 00 00 00 00 00 00 00 00 00 02 00 04 00 00 00 0a 00 00 02 00",
        );
        assert_eq!(
            parse_message(&frame),
            Some(Incoming::IpAssignment {
                ipv4: ipv4.to_vec(),
                ipv6: ipv6.to_vec(),
            })
        );
    }

    #[test]
    fn parse_batch_matches_reference() {
        let frame = hex(
            "06 00 00 00 0a aa 1e 80 01 00 00 00 03 00 00 00 00 00 00 00 00 00 00 00 \
             00 00 00 00 1b 00 00 00 02 0a 80 06 00 00 00 01 00 00 00 04 00 00 00 \
             28 00 00 00 05 00 00 00 aa 16 80 01 00 00 00 01 00 00 00 00 00 00 00 \
             13 00 00 00 02 0a 80 06 00 00 00 05 00 00 00 68 65 6c 6c 6f 00 00",
        );
        assert_eq!(
            parse_message(&frame),
            Some(Incoming::Batch(vec![b"hello".to_vec()]))
        );
    }

    #[test]
    fn serialize_parse_roundtrip() {
        let packets = [
            IpPacketData {
                payload: b"\x45\x00\x00\x14",
                padding_data: None,
            },
            IpPacketData {
                payload: b"payload-two",
                padding_data: None,
            },
        ];
        let frame = serialize_batch_message(&packets).unwrap();
        assert_eq!(
            parse_message(&frame),
            Some(Incoming::Batch(vec![
                b"\x45\x00\x00\x14".to_vec(),
                b"payload-two".to_vec(),
            ]))
        );
    }

    #[test]
    fn malformed_frames_are_rejected() {
        assert_eq!(parse_message(&[]), None);
        assert_eq!(parse_message(&[0xff, 0xff, 0xff, 0xff]), None);
    }
}
