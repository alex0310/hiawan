use super::*;

fn hex(s: &str) -> Vec<u8> {
    let cleaned: String = s.split_whitespace().collect();
    (0..cleaned.len() / 2)
        .map(|i| u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

const GOLDEN: &str = include_str!("../../../../tests/reference/fptn/yaff_golden.txt");

/// Вектор из файла-фикстуры, снятого с C++ 0.4.6 (gen.cpp в tests/reference/fptn).
fn golden(name: &str) -> Vec<u8> {
    for line in GOLDEN.lines() {
        let Some((key, bytes)) = line.split_once(':') else {
            continue;
        };
        if key == name {
            return hex(bytes);
        }
    }
    panic!("нет golden-вектора {name}");
}

#[test]
fn fixture_vectors_match_cpp_reference() {
    let ipv4 = [0x0a, 0x00, 0x00, 0x02];
    let ipv6 = [
        0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
    ];
    assert_eq!(
        serialize_ip_assignment_message(&ipv4, &ipv6),
        golden("ip_assignment")
    );
    assert_eq!(
        serialize_ip_packet_message(b"hello", None),
        golden("inner_ip_packet")
    );
    let one = [IpPacketData {
        payload: b"hello",
        padding_data: None,
    }];
    assert_eq!(
        serialize_batch_message(&one).unwrap(),
        golden("batch_single")
    );
    let two = [
        IpPacketData {
            payload: b"hello",
            padding_data: None,
        },
        IpPacketData {
            payload: b"world!!",
            padding_data: None,
        },
    ];
    assert_eq!(serialize_batch_message(&two).unwrap(), golden("batch_two"));
    assert_eq!(
        parse_message(&golden("batch_single")),
        Some(Incoming::Batch(vec![b"hello".to_vec()]))
    );
}

// Golden vectors produced by the reference C++ YAFF library (see gen.cpp).

#[test]
fn ip_assignment_matches_reference() {
    let ipv4 = [0x0a, 0x00, 0x00, 0x02];
    let ipv6 = [
        0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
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
        0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02,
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

#[test]
fn yaff_edge_branches_are_covered() {
    let mut buf = Buf::new();
    assert_eq!(serialize_offset_array(&mut buf, &[]), 0);
    assert_eq!(
        Field::Scalar {
            id: 7,
            value: 1,
            default: 0
        }
        .id(),
        7
    );
    assert!(serialize_batch_message(&[]).is_none());
    assert!(serialize_batch_message(&[IpPacketData {
        payload: &[],
        padding_data: None,
    }])
    .is_none());
    assert!(!serialize_ip_packet_message(b"x", Some(b"pad")).is_empty());

    // typed_limit без флага flat layout и пустой кадр.
    assert!(FlatReader::new(&[]).is_none());
    assert!(FlatReader::new(&[0, 0]).is_none());

    let mut defaults = vec![0u8; 16];
    defaults[1] = 0x80; // typed_limit = 0x8000, max_id = 0
    let reader = FlatReader::new(&defaults).unwrap();
    assert_eq!(reader.scalar(9, 0, 42), Some(42));
    assert_eq!(reader.nested(9, 0), None);

    let mut null_pointer = vec![0u8; 16];
    null_pointer[0] = 0x0C;
    null_pointer[1] = 0x80; // typed_limit = 0x800C, max_id = 3
    let reader = FlatReader::new(&null_pointer).unwrap();
    assert_eq!(reader.nested(1, 0), None); // pointer == 0

    // Неизвестный тип сообщения.
    let mut unknown = vec![0u8; 16];
    unknown[4] = 0x0C;
    unknown[5] = 0x80;
    unknown[6..10].copy_from_slice(&999u32.to_le_bytes());
    assert!(parse_message(&unknown).is_none());
}
