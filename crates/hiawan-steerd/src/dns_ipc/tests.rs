use super::*;
use crate::peercred::PeerPolicy;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;

fn current_policy() -> PeerPolicy {
    PeerPolicy::new(vec![unsafe { libc::getuid() }], vec![])
}

fn temp_socket(name: &str) -> String {
    let dir = std::env::temp_dir().join("hiawan-dns-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    let _ = std::fs::remove_file(&p);
    p.to_string_lossy().into_owned()
}

const LINE: &str =
    "{\"domain\":\"example.com\",\"ips\":[\"1.2.3.4\",\"::1\"],\"ttl\":300,\"rcode\":0}";

#[test]
fn display_for_all_errors() {
    let all = [
        DnsError::Io("x"),
        DnsError::BadPath,
        DnsError::BadJson,
        DnsError::BadIp("x".into()),
        DnsError::WouldBlock,
        DnsError::FrameTooLarge,
    ];
    for e in &all {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn decode_frame_valid() {
    let r = decode_frame(LINE).unwrap();
    assert_eq!(r.domain, "example.com");
    assert_eq!(r.ips.len(), 2);
    assert_eq!(r.ips[0], IpAddr::V4([1, 2, 3, 4]));
    assert_eq!(r.ttl, 300);
    assert_eq!(r.rcode, 0);
}

#[test]
fn decode_frame_rejects_bad_json_ip_and_oversize() {
    assert_eq!(decode_frame("not json"), Err(DnsError::BadJson));
    assert!(matches!(
        decode_frame("{\"domain\":\"x\",\"ips\":[\"bad\"],\"ttl\":1,\"rcode\":0}"),
        Err(DnsError::BadIp(_))
    ));
    let big = "x".repeat(MAX_FRAME_BYTES + 1);
    assert_eq!(decode_frame(&big), Err(DnsError::FrameTooLarge));
}

#[test]
fn encode_decode_roundtrip_v4() {
    let rec = DnsRecord {
        domain: "a.example".to_string(),
        ips: vec![IpAddr::V4([10, 0, 0, 1])],
        ttl: 120,
        rcode: 0,
    };
    assert_eq!(decode_frame(&encode_frame(&rec)).unwrap(), rec);
}

#[test]
fn bind_accept_and_poll_once() {
    let path = temp_socket("dns.sock");
    let mut listener = DnsListener::bind_with_policy(&path, current_policy()).unwrap();
    assert_eq!(listener.path(), path);
    assert!(listener.fd() >= 0);
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);

    // Нет соединений — пустой результат, без блокировки.
    assert!(listener.poll_once().unwrap().is_empty());
    assert!(listener.take_denied().is_empty());

    let mut client = UnixStream::connect(&path).unwrap();
    client.write_all(LINE.as_bytes()).unwrap();
    client.write_all(b"\n").unwrap();
    client.flush().unwrap();
    // Даём ядру доставить данные в неблокирующий слушающий сокет.
    for _ in 0..100 {
        if let Ok(v) = listener.poll_once() {
            if !v.is_empty() {
                assert_eq!(v[0].domain, "example.com");
                return;
            }
        }
        std::thread::yield_now();
    }
    panic!("poll_once не принял NDJSON");
}

#[test]
fn data_sent_after_accept_is_not_lost() {
    let path = temp_socket("late-data.sock");
    let mut listener = DnsListener::bind_with_policy(&path, current_policy()).unwrap();
    let mut client = UnixStream::connect(&path).unwrap();

    // Первый проход принимает соединение, но данных ещё нет: раньше здесь
    // сокет закрывался по EAGAIN и запись клиента терялась.
    assert!(listener.poll_once().unwrap().is_empty());
    assert_eq!(listener.pending.len(), 1);

    client.write_all(format!("{LINE}\n").as_bytes()).unwrap();
    let recs = listener.poll_once().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].domain, "example.com");
    // Клиент может прислать ещё записи по тому же соединению — оно остаётся.
    assert_eq!(listener.pending.len(), 1);
}

#[test]
fn partial_line_is_buffered_until_newline() {
    let path = temp_socket("partial.sock");
    let mut listener = DnsListener::bind_with_policy(&path, current_policy()).unwrap();
    let mut client = UnixStream::connect(&path).unwrap();

    let (head, tail) = LINE.split_at(20);
    client.write_all(head.as_bytes()).unwrap();
    assert!(listener.poll_once().unwrap().is_empty());

    client.write_all(tail.as_bytes()).unwrap();
    client.write_all(b"\n").unwrap();
    let recs = listener.poll_once().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].domain, "example.com");
}

#[test]
fn several_lines_in_one_write_are_all_decoded() {
    let path = temp_socket("multi.sock");
    let mut listener = DnsListener::bind_with_policy(&path, current_policy()).unwrap();
    let mut client = UnixStream::connect(&path).unwrap();
    client
        .write_all(format!("{LINE}\n{LINE}\n").as_bytes())
        .unwrap();
    let recs = listener.poll_once().unwrap();
    assert_eq!(recs.len(), 2);
    assert!(recs.iter().all(|r| r.domain == "example.com"));
}

#[test]
fn bad_line_does_not_hide_valid_records() {
    let path = temp_socket("bad-line.sock");
    let mut listener = DnsListener::bind_with_policy(&path, current_policy()).unwrap();
    let mut client = UnixStream::connect(&path).unwrap();
    client
        .write_all(format!("not json\n{LINE}\n").as_bytes())
        .unwrap();
    let recs = listener.poll_once().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].domain, "example.com");
}

#[test]
fn oversized_frame_closes_connection_without_error() {
    let path = temp_socket("oversize.sock");
    let mut listener = DnsListener::bind_with_policy(&path, current_policy()).unwrap();
    let mut client = UnixStream::connect(&path).unwrap();
    client.write_all(&vec![b'x'; MAX_FRAME_BYTES + 1]).unwrap();
    assert!(listener.poll_once().unwrap().is_empty());
    assert!(listener.pending.is_empty());
}

#[test]
fn bind_rejects_empty_and_long_path() {
    assert!(matches!(DnsListener::bind(""), Err(DnsError::BadPath)));
    let long = format!("/tmp/{}", "x".repeat(200));
    assert!(matches!(DnsListener::bind(&long), Err(DnsError::BadPath)));
}

#[test]
fn epoll_registration_tracks_accepted_connections() {
    let path = temp_socket("epoll.sock");
    let mut listener = DnsListener::bind_with_policy(&path, current_policy()).unwrap();
    let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    assert!(epfd >= 0);
    assert!(listener.register_epoll(epfd).is_ok());

    let _client = UnixStream::connect(&path).unwrap();
    assert!(listener.poll_once().unwrap().is_empty());
    assert!(listener.owns_fd(listener.fd()));
    assert_eq!(listener.pending.len(), 1);
    assert!(listener.owns_fd(listener.pending[0].fd));
    assert!(!listener.owns_fd(-123));
    unsafe { libc::close(epfd) };
}

#[test]
fn unauthorized_peer_is_closed_before_reading() {
    if unsafe { libc::getuid() } == 0 {
        return; // root разрешён политикой по умолчанию — проверять нечего.
    }
    let path = temp_socket("peercred.sock");
    let mut listener = DnsListener::bind(&path).unwrap();
    let mut client = UnixStream::connect(&path).unwrap();
    client.write_all(format!("{LINE}\n").as_bytes()).unwrap();
    assert!(listener.poll_once().unwrap().is_empty());
    assert!(listener.pending.is_empty());
    assert_eq!(listener.take_denied().len(), 1);
    // После DEFAULT_MAX_EVENTS отказов от одного uid/gid логи затихают.
    for _ in 1..crate::peercred::DEFAULT_MAX_EVENTS {
        let _client = UnixStream::connect(&path).unwrap();
        assert!(listener.poll_once().unwrap().is_empty());
        assert_eq!(listener.take_denied().len(), 1);
    }
    let _last = UnixStream::connect(&path).unwrap();
    assert!(listener.poll_once().unwrap().is_empty());
    assert!(listener.take_denied().is_empty());
}

#[test]
fn constants_are_stable() {
    assert_eq!(DNS_SOCKET_PATH, "/run/hiawan/dns.sock");
    assert_eq!(DNS_SOCKET_MODE, 0o660);
    assert_eq!(MAX_FRAME_BYTES, 65536);
    assert_eq!(MAX_PENDING_CONNS, 32);
}

#[test]
fn encode_frame_covers_ipv6_format() {
    let rec = DnsRecord {
        domain: "v6.example".to_string(),
        ips: vec![IpAddr::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])],
        ttl: 60,
        rcode: 0,
    };
    let encoded = encode_frame(&rec);
    assert!(encoded.contains("0000:0000"), "{encoded}");
    assert!(decode_frame(&encoded).is_ok());
}

#[test]
fn drain_lines_skips_blank_lines_and_uses_eof_tail() {
    let mut out = Vec::new();
    let mut buf = b"\n  \n".to_vec();
    DnsListener::drain_lines(&mut buf, false, &mut out);
    assert!(out.is_empty());

    let mut buf = LINE.as_bytes().to_vec();
    DnsListener::drain_lines(&mut buf, true, &mut out);
    assert_eq!(out.len(), 1);

    let mut buf = b"   ".to_vec();
    DnsListener::drain_lines(&mut buf, true, &mut out);
    assert_eq!(out.len(), 1);

    let mut buf = LINE.as_bytes().to_vec();
    DnsListener::drain_lines(&mut buf, false, &mut out);
    assert_eq!(out.len(), 1);
}

#[test]
fn register_epoll_retries_pending_connections_and_reports_bad_epfd() {
    let path = temp_socket("epoll");
    let mut listener = DnsListener::bind_with_policy(&path, current_policy()).unwrap();
    let client = UnixStream::connect(&path).unwrap();
    listener.accept_pending();
    assert_eq!(listener.pending.len(), 1);

    let epfd = unsafe { libc::epoll_create1(0) };
    assert!(epfd >= 0);
    assert!(listener.register_epoll(epfd).is_ok());
    // Повторная регистрация того же fd: epoll_ctl(ADD) возвращает EEXIST.
    assert!(listener.register_epoll(epfd).is_err());
    unsafe { libc::close(epfd) };
    drop(client);
    let _ = std::fs::remove_file(&path);
}
