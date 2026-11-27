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
