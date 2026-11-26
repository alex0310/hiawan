//! Интеграционный тест WAR+ без реального ключа и без внешней сети:
//! локальный mock HTTP-сервер проверяет PUT /reg/{id}/account.

use super::*;
use crate::warp::{load_profile, save_profile, tests::profile, WARP_API_BASE};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::string::ToString;

fn read_request(stream: &mut TcpStream) -> (String, String) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "mock: клиент закрылся до заголовков");
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    while raw.len() < header_end + content_len {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "mock: клиент закрылся до тела");
        raw.extend_from_slice(&buf[..n]);
    }
    let body = String::from_utf8_lossy(&raw[header_end..header_end + content_len]).to_string();
    (head, body)
}

#[test]
fn license_put_against_loopback_mock_updates_profile_without_losing_secrets() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let (head, body) = read_request(&mut stream);
        let lower = head.to_ascii_lowercase();
        assert_eq!(
            head.lines().next().unwrap(),
            "PUT /v0a4005/reg/dev-123/account HTTP/1.1"
        );
        assert!(lower.contains("authorization: bearer tok-456"));
        assert!(lower.contains("content-type: application/json"));
        assert!(lower.contains("host: api.cloudflareclient.com"));
        assert_eq!(body, r#"{"license":"TEST-LICENSE"}"#);
        let reply_body = r#"{"account_type":"unlimited","warp_plus":true}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            reply_body.len(),
            reply_body
        );
        stream.write_all(reply.as_bytes()).unwrap();
    });

    let mut transport = |req: &HttpRequest| -> Result<HttpReply, WarpError> {
        let mut stream = TcpStream::connect(addr).map_err(|_| WarpError::Io("mock connect"))?;
        let path = req.url.strip_prefix(WARP_API_BASE).unwrap_or(&req.url);
        let mut request = format!("{} {} HTTP/1.1\r\n", req.method, path);
        for (key, value) in &req.headers {
            request.push_str(&format!("{}: {}\r\n", key, value));
        }
        request.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            req.body.len(),
            req.body
        ));
        stream
            .write_all(request.as_bytes())
            .map_err(|_| WarpError::Io("mock write"))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|_| WarpError::Io("mock read"))?;
        let text = String::from_utf8_lossy(&raw);
        let (head, body) = text.split_once("\r\n\r\n").ok_or(WarpError::BadJson)?;
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(WarpError::BadJson)?;
        Ok(HttpReply {
            status,
            body: body.to_string(),
        })
    };

    let mut p = profile();
    p.private_key = "TEST-PRIVATE-KEY".to_string();
    let endpoints = p.endpoints.clone();
    let token = p.access_token.clone();
    let status = activate_license(
        &mut p,
        "/v0a4005/reg",
        "TEST-LICENSE",
        &token,
        &mut transport,
    )
    .unwrap();
    server.join().unwrap();

    assert_eq!(status.account_type, "unlimited");
    assert!(status.warp_plus);
    assert_eq!(p.private_key, "TEST-PRIVATE-KEY");
    assert_eq!(p.endpoints, endpoints);
    assert_eq!(p.license.as_deref(), Some("TEST-LICENSE"));

    let dir = std::env::temp_dir().join(format!("hiawan-license-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("warp.json");
    save_profile(path.to_str().unwrap(), &p).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let loaded = load_profile(path.to_str().unwrap()).unwrap();
    assert_eq!(loaded.private_key, "TEST-PRIVATE-KEY");
    assert_eq!(loaded.endpoints, endpoints);
    assert_eq!(loaded.license.as_deref(), Some("TEST-LICENSE"));
    assert_eq!(loaded.account_type.as_deref(), Some("unlimited"));
    assert!(loaded.warp_plus);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parse_license_response_accepts_flat_and_result_wrappers() {
    let flat = parse_license_response(
        r#"{"account_type":"unlimited","warp_plus":true}"#,
        Some(200),
    )
    .unwrap();
    assert_eq!(flat.account_type, "unlimited");
    assert!(flat.warp_plus);
    let wrapped = parse_license_response(
        r#"{"result":{"account":{"type":"unlimited","warp_plus":"true"}}}"#,
        Some(204),
    )
    .unwrap();
    assert_eq!(wrapped, flat);
}

#[test]
fn parse_license_response_rejects_bad_status_payload_and_inactive_account() {
    assert_eq!(
        parse_license_response(
            r#"{"account_type":"unlimited","warp_plus":true}"#,
            Some(403)
        ),
        Err(WarpError::LicenseNotActive)
    );
    assert_eq!(
        parse_license_response(r#"{"account_type":"unlimited","warp_plus":true}"#, None),
        Err(WarpError::LicenseNotActive)
    );
    assert_eq!(
        parse_license_response("nope", Some(200)),
        Err(WarpError::BadJson)
    );
    assert_eq!(
        parse_license_response(r#"{"account_type":"free","warp_plus":true}"#, Some(200)),
        Err(WarpError::LicenseNotActive)
    );
    assert_eq!(
        parse_license_response(
            r#"{"account_type":"unlimited","warp_plus":false}"#,
            Some(200)
        ),
        Err(WarpError::LicenseNotActive)
    );
    assert_eq!(
        parse_license_response(r#"{"warp_plus":true}"#, Some(200)),
        Err(WarpError::MissingField("account_type"))
    );
}

#[test]
fn old_profile_without_warp_plus_fields_loads() {
    let old = r#"{"device_id":"dev","access_token":"tok","private_key":"pk",
        "peer_public_key":"peer","ipv4":"172.16.0.2","ipv6":"","client_id":"",
        "endpoints":[{"host":"162.159.192.1","port":2408}],"awg":null,"license":null}"#;
    let p: WarpProfile = serde_json::from_str(old).unwrap();
    assert_eq!(p.account_type, None);
    assert!(!p.warp_plus);
    assert_eq!(p.private_key, "pk");
}

#[test]
fn license_transport_propagates_error_without_mutating_profile() {
    let mut p = profile();
    let before = p.clone();
    let mut fail = |_req: &HttpRequest| Err::<HttpReply, WarpError>(WarpError::Io("mock down"));
    let err = activate_license(&mut p, "/v0a2158/reg", "KEY", "tok-456", &mut fail).unwrap_err();
    assert_eq!(err, WarpError::Io("mock down"));
    assert_eq!(p, before);
}
