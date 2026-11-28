//! Unit-тесты клиента Generic Netlink (§23/§20 ТЗ).

use super::*;

#[test]
fn uapi_header_matches_rust_constants() {
    for (name, value) in [
        ("HIAWAN_CMD_REGISTER", HIAWAN_CMD_REGISTER),
        ("HIAWAN_CMD_PACKET_EVENT", HIAWAN_CMD_PACKET_EVENT),
        ("HIAWAN_CMD_SET_VERDICT", HIAWAN_CMD_SET_VERDICT),
    ] {
        assert!(UAPI_HEADER.contains(&std::format!("{} = {}", name, value)));
    }
    assert!(UAPI_HEADER.contains("HIAWAN_GENL_NAME"));
    assert!(UAPI_HEADER.contains("\"HIAWAN_GENL\""));
    assert!(UAPI_HEADER.contains("0xFFFF0000u"));
    assert!(UAPI_HEADER.contains("HIAWAN_MAX_INSPECT_PACKETS 5"));
    assert_eq!(HIAWAN_GENL_VERSION, 1);
}

#[test]
fn align4_and_errors() {
    assert_eq!(align4(0), 0);
    assert_eq!(align4(1), 4);
    assert_eq!(align4(5), 8);
    for e in [
        GenlError::Io("x"),
        GenlError::NotReady,
        GenlError::BadMessage,
        GenlError::TooShort,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn recv_errno_actions() {
    assert_eq!(handle_recv_errno(libc::EAGAIN), RecvAction::WouldBlock);
    assert_eq!(handle_recv_errno(libc::ENOBUFS), RecvAction::Enobufs);
    assert_eq!(handle_recv_errno(libc::EINVAL), RecvAction::WouldBlock);
}

#[test]
fn ctrl_getfamily_message_is_well_formed() {
    let m = build_ctrl_getfamily(7);
    assert_eq!(m.len() % 4, 0);
    assert_eq!(
        u32::from_le_bytes(m[0..4].try_into().unwrap()) as usize,
        m.len()
    );
    assert_eq!(
        u16::from_le_bytes(m[4..6].try_into().unwrap()),
        GENL_ID_CTRL
    );
    assert_eq!(m[16], CTRL_CMD_GETFAMILY);
    assert!(m.windows(12).any(|w| w.starts_with(b"HIAWAN_GENL\0")));
}

#[test]
fn register_message_contains_command() {
    let m = build_register(42, 1);
    assert_eq!(u16::from_le_bytes(m[4..6].try_into().unwrap()), 42);
    assert_eq!(m[16], HIAWAN_CMD_REGISTER);
    assert_eq!(m[17], HIAWAN_GENL_VERSION);
}

#[test]
fn verdict_flags_and_message_roundtrip() {
    let v = VerdictMsg {
        src_ip: [10, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        dst_ip: [34, 160, 111, 145, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        src_port: 12345,
        dst_port: 443,
        l4_proto: 6,
        l3_family: 2,
        ..VerdictMsg::new(0xDEADBEEF, 1, 0x2A, true, false)
    };
    assert_eq!(v.flags(), HIAWAN_VERDICT_BYPASS);
    let dropped = VerdictMsg { drop: true, ..v };
    assert_eq!(dropped.flags(), HIAWAN_VERDICT_BYPASS | HIAWAN_VERDICT_DROP);
    let m = build_set_verdict(42, 3, &v);
    assert_eq!(m.len() % 4, 0);
    let attrs = parse_attrs(&m[NLMSG_HDR_LEN + GENL_HDR_LEN..]).unwrap();
    assert!(attrs
        .iter()
        .any(|(t, val)| *t == HIAWAN_ATTR_CT_ID && val.as_slice() == 0xDEADBEEFu32.to_le_bytes()));
    assert!(attrs
        .iter()
        .any(|(t, val)| *t == HIAWAN_ATTR_ROUTE_ID && val.as_slice() == [1u8]));
    assert!(attrs
        .iter()
        .any(|(t, val)| *t == HIAWAN_ATTR_SRC_IP && val.as_slice() == [10, 0, 0, 7]));
    assert!(attrs
        .iter()
        .any(|(t, val)| *t == HIAWAN_ATTR_DST_IP && val.as_slice() == [34, 160, 111, 145]));
    assert!(attrs
        .iter()
        .any(|(t, val)| *t == HIAWAN_ATTR_SRC_PORT && val.as_slice() == 12345u16.to_le_bytes()));
    assert!(attrs
        .iter()
        .any(|(t, val)| *t == HIAWAN_ATTR_DST_PORT && val.as_slice() == 443u16.to_le_bytes()));
}

#[test]
fn packet_event_parse_roundtrip() {
    let mut frame = new_message(42, 0, 9);
    frame.push(HIAWAN_CMD_PACKET_EVENT);
    frame.push(HIAWAN_GENL_VERSION);
    frame.extend_from_slice(&[0u8; 2]);
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_CT_ID, &77u32.to_le_bytes()));
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_PACKET_NUM, &[3]));
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_PAYLOAD, b"\x16\x03\x01hello"));
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_SRC_IP, &[10, 0, 0, 7]));
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_DST_IP, &[34, 160, 111, 145]));
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_SRC_PORT, &12345u16.to_le_bytes()));
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_DST_PORT, &443u16.to_le_bytes()));
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_L4_PROTO, &6u8.to_le_bytes()));
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_L3_FAMILY, &2u8.to_le_bytes()));
    finish_message(&mut frame, 9);
    let ev = parse_packet_event(&frame).unwrap().unwrap();
    assert_eq!(ev.ct_id, 77);
    assert_eq!(ev.packet_num, 3);
    assert_eq!(ev.payload, b"\x16\x03\x01hello".to_vec());
    assert_eq!(ev.src_ip[..4], [10, 0, 0, 7]);
    assert_eq!(ev.dst_ip[..4], [34, 160, 111, 145]);
    assert_eq!(ev.src_port, 12345);
    assert_eq!(ev.dst_port, 443);
    assert_eq!(ev.l4_proto, 6);
    assert_eq!(ev.l3_family, 2);
    assert_eq!(parse_packet_event(&[0u8; 3]), Err(GenlError::TooShort));
    let not_event = build_register(42, 1);
    assert_eq!(parse_packet_event(&not_event).unwrap(), None);
}

#[test]
fn parse_attrs_rejects_bad_length() {
    assert_eq!(parse_attrs(&[0, 0, 0, 0]), Err(GenlError::BadMessage));
    assert!(parse_attrs(&[]).unwrap().is_empty());
    let good = [8u8, 0, 1, 0, 1, 2, 3, 4];
    assert_eq!(parse_attrs(&good).unwrap(), vec![(1u16, vec![1, 2, 3, 4])]);
}

#[test]
fn parse_ctrl_family_id_extracts_value() {
    let mut frame = new_message(GENL_ID_CTRL, 0, 1);
    frame.push(CTRL_CMD_GETFAMILY);
    frame.push(2);
    frame.extend_from_slice(&[0u8; 2]);
    frame.extend_from_slice(&attr_bytes(CTRL_ATTR_FAMILY_ID, &31u32.to_le_bytes()));
    finish_message(&mut frame, 1);
    assert_eq!(parse_ctrl_family_id(&frame), Some(31));
    assert_eq!(parse_ctrl_family_id(&[0u8; 2]), None);
}

#[test]
fn real_netlink_socket_opens_without_root() {
    let mut c = GenlClient::open().unwrap();
    assert!(c.fd() >= 0);
    assert!(c.family_id().is_none());
    // Без загруженного kmod-hiawan резолвинг должен вернуть None, а не панику.
    let _ = c.resolve_family();
    assert_eq!(c.register(), Err(GenlError::NotReady));
    let v = VerdictMsg::new(1, 2, 3, true, false);
    assert_eq!(c.set_verdict(&v), Err(GenlError::NotReady));
    let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(epfd >= 0);
    assert!(c.register_epoll(epfd).is_ok());
    assert!(c.poll_once().unwrap().is_empty());
    unsafe { libc::close(epfd) };
}

#[test]
fn genl_client_send_recv_paths_over_socketpair() {
    let mut fds = [0i32; 2];
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
        0
    );
    let mut c = GenlClient {
        fd: fds[0],
        family_id: Some(31),
        seq: 1,
    };
    assert!(c.register().is_ok());
    let v = VerdictMsg::new(1, 2, 3, true, false);
    assert!(c.set_verdict(&v).is_ok());
    // send проходит, а recv на пустом сокете даёт EAGAIN → None, без паники.
    assert!(c.resolve_family().is_none());
    assert!(c.register_epoll(-1).is_err());

    let mut frame = new_message(42, 0, 9);
    frame.push(HIAWAN_CMD_PACKET_EVENT);
    frame.push(HIAWAN_GENL_VERSION);
    frame.extend_from_slice(&[0u8; 2]);
    frame.extend_from_slice(&attr_bytes(HIAWAN_ATTR_CT_ID, &77u32.to_le_bytes()));
    finish_message(&mut frame, 9);
    assert_eq!(
        unsafe { libc::send(fds[1], frame.as_ptr().cast(), frame.len(), 0) },
        frame.len() as isize
    );
    let events = c.poll_once().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].ct_id, 77);
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
}
