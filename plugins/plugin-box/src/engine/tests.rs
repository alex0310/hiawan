use super::*;
use std::io::{BufRead, BufReader};

fn profile(listen: &str, server: &str, port: u16, outbound: &str) -> String {
    format!(
        r#"{{"engine":"light","outbound_kind":"{outbound}","listen":"{listen}","server":"{server}","port":{port},"fwmark":0}}"#
    )
}

#[test]
fn set_mark_is_best_effort() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    // Без CAP_NET_ADMIN ядро вариантно возвращает EPERM — оба исхода допустимы.
    let _ = set_so_mark(&stream, 0);
}

#[test]
fn light_engine_proxies_http_connect_tcp() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let echo = thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            let _ = s.write_all(line.as_bytes());
        }
    });

    let mut engine = LightEngine::default();
    let params = BoxStartParams {
        profile: profile("127.0.0.1:0", "127.0.0.1", up_addr.port(), "http"),
        outbound_kind: "http".into(),
        fwmark: 0,
        config_path: "/tmp/hiawan-box-http.json".into(),
    };
    let proxy = engine.start(&params).unwrap().proxy.unwrap();
    let mut client = TcpStream::connect(&proxy).unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: example\r\n\r\n",
                up_addr.port()
            )
            .as_bytes(),
        )
        .unwrap();
    let mut reply = Vec::new();
    loop {
        let mut b = [0u8; 1];
        client.read_exact(&mut b).unwrap();
        reply.push(b[0]);
        if reply.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 200"));
    client.write_all(b"ping\n").unwrap();
    let mut line = String::new();
    BufReader::new(client.try_clone().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ping\n");
    assert!(engine.stop().unwrap());
    echo.join().unwrap();
}

#[test]
fn light_engine_sni_sniff_bypasses_upstream() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let echo = thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0);
        let _ = s.write_all(b"sni-ok\n");
    });

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("hiawan-box-sni-{nanos}.txt"));
    std::fs::write(&path, "localhost\n").unwrap();
    let profile = format!(
        r#"{{"engine":"light","outbound_kind":"socks5","listen":"127.0.0.1:0","server":"127.0.0.1","port":1,"fwmark":0,"domains_file":"{}"}}"#,
        path.display()
    );
    let mut engine = LightEngine::default();
    let params = BoxStartParams {
        profile,
        outbound_kind: "socks5".into(),
        fwmark: 0,
        config_path: "/tmp/hiawan-box-sni.json".into(),
    };
    let proxy = engine.start(&params).unwrap().proxy.unwrap();
    let mut client = TcpStream::connect(&proxy).unwrap();
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&up_addr.port().to_be_bytes());
    client.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0u8; 2];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0]);
    client.write_all(&req).unwrap();
    let mut ok = [0u8; 10];
    client.read_exact(&mut ok).unwrap();
    assert_eq!(&ok[..2], &[5, 0]);
    client
        .write_all(&crate::sni::test_client_hello(b"localhost"))
        .unwrap();
    let mut line = String::new();
    BufReader::new(client.try_clone().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "sni-ok\n");
    assert!(engine.stop().unwrap());
    echo.join().unwrap();
    let _ = std::fs::remove_file(path);
}

#[test]
fn light_engine_bypasses_upstream_for_split_domain() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let echo = thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            let _ = s.write_all(line.as_bytes());
        }
    });

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("hiawan-box-split-{nanos}.txt"));
    std::fs::write(&path, "*.example.com\nlocalhost\n").unwrap();

    let mut engine = LightEngine::default();
    let profile = format!(
        r#"{{"engine":"light","outbound_kind":"socks5","listen":"127.0.0.1:0","server":"127.0.0.1","port":1,"fwmark":0,"domains_file":"{}"}}"#,
        path.display()
    );
    let params = BoxStartParams {
        profile,
        outbound_kind: "socks5".into(),
        fwmark: 0,
        config_path: "/tmp/hiawan-box-split.json".into(),
    };
    let proxy = engine.start(&params).unwrap().proxy.unwrap();
    let mut client = TcpStream::connect(&proxy).unwrap();
    let host = b"localhost";
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&up_addr.port().to_be_bytes());
    client.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0u8; 2];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0]);
    client.write_all(&req).unwrap();
    let mut ok = [0u8; 10];
    client.read_exact(&mut ok).unwrap();
    assert_eq!(&ok[..2], &[5, 0]);
    client.write_all(b"direct\n").unwrap();
    let mut line = String::new();
    BufReader::new(client.try_clone().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "direct\n");
    assert!(engine.stop().unwrap());
    echo.join().unwrap();
    let _ = std::fs::remove_file(path);
}

#[test]
fn light_engine_proxies_socks5_tcp() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let echo = thread::spawn(move || {
        let (mut s, _) = upstream.accept().unwrap();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            let _ = s.write_all(line.as_bytes());
        }
    });

    let mut engine = LightEngine::default();
    let params = BoxStartParams {
        profile: profile("127.0.0.1:0", "127.0.0.1", up_addr.port(), "socks5"),
        outbound_kind: "socks5".into(),
        fwmark: 0,
        config_path: "/tmp/hiawan-box-light.json".into(),
    };
    let started = engine.start(&params).unwrap();
    let proxy = started.proxy.unwrap();
    let mut client = TcpStream::connect(&proxy).unwrap();
    let host = b"127.0.0.1";
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&up_addr.port().to_be_bytes());
    client.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0u8; 2];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0]);
    client.write_all(&req).unwrap();
    let mut ok = [0u8; 10];
    client.read_exact(&mut ok).unwrap();
    assert_eq!(&ok[..2], &[5, 0]);
    client.write_all(b"ping\n").unwrap();
    let mut line = String::new();
    BufReader::new(client.try_clone().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ping\n");

    assert_eq!(engine.status().state, "running");
    assert!(engine.stop().unwrap());
    assert_eq!(engine.status().state, "down");
    echo.join().unwrap();

    let bad = BoxStartParams {
        profile: r#"{"engine":"external","outbound_kind":"socks5","listen":"127.0.0.1:0","server":"127.0.0.1","port":1,"fwmark":0}"#.to_string(),
        outbound_kind: "socks5".into(),
        fwmark: 0,
        config_path: "/tmp/hiawan-box-light.json".into(),
    };
    assert!(engine.start(&bad).is_err());
}

fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).unwrap();
    let (server, _) = listener.accept().unwrap();
    let _ = client;
    (client, server)
}

#[test]
fn socks5_handshake_rejects_bad_inputs() {
    use std::io::Write;

    let cases: Vec<(Vec<u8>, u8)> = vec![
        (vec![], 4),
        (vec![1, 1], 5),
        (vec![1, 0, 5, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0], 5),
        (vec![1, 0, 5, 1, 0, 3, 1, 0xff, 0, 80], 5),
        (vec![1, 0, 5, 1, 0, 9], 5),
    ];
    for (bytes, first) in cases {
        let (mut client, mut server) = tcp_pair();
        client.write_all(&bytes).unwrap();
        assert!(socks5_handshake(&mut server, first).is_err());
    }
}

#[test]
fn socks5_handshake_accepts_ipv6_domain_and_ipv4() {
    use std::io::Write;

    // IPv4: [5,1,0,ATYP=1, ip, port]
    let (mut client, mut server) = tcp_pair();
    client
        .write_all(&[1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .unwrap();
    assert_eq!(
        socks5_handshake(&mut server, 5).unwrap(),
        ("127.0.0.1".to_string(), 80, true)
    );

    // IPv6: ATYP=4, 16 bytes, port
    let (mut client, mut server) = tcp_pair();
    let mut req = vec![1, 0, 5, 1, 0, 4];
    req.extend_from_slice(&[0u8; 15]);
    req.push(1);
    req.extend_from_slice(&[0, 80]);
    client.write_all(&req).unwrap();
    let (host, port, socks) = socks5_handshake(&mut server, 5).unwrap();
    assert_eq!(host, "::1");
    assert_eq!(port, 80);
    assert!(socks);
}

#[test]
fn http_connect_handshake_rejects_bad_requests() {
    use std::io::Write;

    let cases: Vec<&[u8]> = vec![
        b"GET / HTTP/1.1\r\n\r\n",
        b"CONNECT example.com\r\n\r\n",
        b"CONNECT example.com:bad HTTP/1.1\r\n\r\n",
        b"CONNECT \xff\xfe:80 HTTP/1.1\r\n\r\n",
    ];
    for body in cases {
        let (mut client, mut server) = tcp_pair();
        client.write_all(body).unwrap();
        assert!(http_connect_handshake(&mut server, body[0]).is_err());
    }
}

fn uds_tcp_pair() -> (TcpStream, std::os::unix::net::UnixStream) {
    use std::os::fd::{FromRawFd, IntoRawFd};
    let (local, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let stream = unsafe { TcpStream::from_raw_fd(local.into_raw_fd()) };
    (stream, peer)
}

#[test]
fn socks5_handshake_covers_address_types_and_errors() {
    use std::io::Write;

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(&[1, 0, 5, 1, 0, 1, 1, 2, 3, 4, 0x01, 0xbb])
        .unwrap();
    let (host, port, socks) = socks5_handshake(&mut stream, 5).unwrap();
    assert_eq!(host, "1.2.3.4");
    assert_eq!(port, 443);
    assert!(socks);

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(&[1, 0, 5, 1, 0, 3, 3, b'a', b'b', b'c', 0x00, 0x50])
        .unwrap();
    let (host, port, _) = socks5_handshake(&mut stream, 5).unwrap();
    assert_eq!(host, "abc");
    assert_eq!(port, 80);

    let (mut stream, mut peer) = uds_tcp_pair();
    let mut req = vec![1, 0, 5, 1, 0, 4];
    req.extend_from_slice(&[0u8; 16]);
    req.extend_from_slice(&[0x01, 0xbb]);
    peer.write_all(&req).unwrap();
    let (host, port, _) = socks5_handshake(&mut stream, 5).unwrap();
    assert_eq!(host, "::");
    assert_eq!(port, 443);

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(&[4]).unwrap();
    assert!(socks5_handshake(&mut stream, 4).is_err());

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(&[1, 2, 0, 1]).unwrap();
    assert!(socks5_handshake(&mut stream, 5).is_err());

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(&[1, 0, 5, 2, 0, 1, 1, 1, 1, 1, 0, 80])
        .unwrap();
    assert!(socks5_handshake(&mut stream, 5).is_err());

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(&[1, 0, 5, 1, 0, 9]).unwrap();
    assert!(socks5_handshake(&mut stream, 5).is_err());

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(&[1, 0, 5, 1, 0, 3, 2, 0xff, 0xff, 0, 80])
        .unwrap();
    assert!(socks5_handshake(&mut stream, 5).is_err());
}

#[test]
fn http_connect_handshake_covers_success_and_errors() {
    use std::io::Write;

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(b"ONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let (host, port, socks) = http_connect_handshake(&mut stream, b'C').unwrap();
    assert_eq!(host, "example.com");
    assert_eq!(port, 443);
    assert!(!socks);

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(b"ET / HTTP/1.1\r\n\r\n").unwrap();
    assert!(http_connect_handshake(&mut stream, b'G').is_err());

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(b"ONNECT example.com HTTP/1.1\r\n\r\n")
        .unwrap();
    assert!(http_connect_handshake(&mut stream, b'C').is_err());

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(b"ONNECT example.com:bad HTTP/1.1\r\n\r\n")
        .unwrap();
    assert!(http_connect_handshake(&mut stream, b'C').is_err());

    let (mut stream, mut peer) = uds_tcp_pair();
    peer.write_all(b"ONNECT example.com:443 HTTP/1.1\r\nHost: x\n")
        .unwrap();
    drop(peer);
    assert!(http_connect_handshake(&mut stream, b'C').is_err());
}
