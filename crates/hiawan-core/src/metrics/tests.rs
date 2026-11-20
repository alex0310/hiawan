//! Unit-тесты контракта минимального HTTP-ответа /metrics (§9).

use super::*;

#[test]
fn constants_are_fixed_by_customer() {
    assert_eq!(METRICS_ADDR, "127.0.0.1:9842");
    assert_eq!(METRICS_PORT, 9842);
    assert_eq!(METRICS_PATH, "/metrics");
    assert!(!METRICS_ADDR.starts_with("0.0.0.0"));
}

#[test]
fn response_head_is_exactly_the_required_bytes() {
    let expected =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nConnection: close\r\n\r\n";
    assert_eq!(RESPONSE_HEAD, expected);
    assert_eq!(RESPONSE_HEAD.len(), 79);
}

#[test]
fn accepts_get_metrics_requests() {
    assert!(is_metrics_request(
        b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n"
    ));
    assert!(is_metrics_request(b"GET /metrics HTTP/1.0\r\n"));
    assert!(is_metrics_request(b"GET /metrics\r\n"));
    assert!(is_metrics_request(b"GET /metrics?x=1 HTTP/1.1\r\n"));
    assert!(is_metrics_request(b"GET /metrics"));
}

#[test]
fn rejects_everything_else() {
    for bad in [
        &b"POST /metrics HTTP/1.1\r\n"[..],
        &b"GET /other HTTP/1.1\r\n"[..],
        &b"HEAD /metrics HTTP/1.1\r\n"[..],
        &b""[..],
        &b"\r\n\r\n"[..],
    ] {
        assert!(!is_metrics_request(bad));
    }
}

#[test]
fn head_end_finds_terminator() {
    assert_eq!(
        head_end(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n"),
        Some(34)
    );
    assert_eq!(head_end(b"GET /metrics"), None);
    assert_eq!(head_end(b"\r\n\r\n"), Some(4));
}

#[test]
fn render_response_starts_with_head_and_ends_with_body() {
    let body = b"hiawan_core_rss_bytes 123\n".to_vec();
    let out = render_response(&body);
    assert!(out.starts_with(RESPONSE_HEAD));
    assert!(out.ends_with(&body));
    assert_eq!(out.len(), RESPONSE_HEAD.len() + body.len());
}

#[test]
fn render_response_with_empty_body_is_just_head() {
    assert_eq!(render_response(&[]), RESPONSE_HEAD.to_vec());
}

#[test]
fn response_has_no_crypto_or_extra_headers() {
    let text = core::str::from_utf8(RESPONSE_HEAD).unwrap();
    assert!(!text.contains("Basic"));
    assert!(!text.contains("Authorization"));
    assert!(!text.contains("Keep-Alive"));
    assert!(!text.contains("Transfer-Encoding"));
    assert!(text.contains("Connection: close"));
    assert!(text.contains("version=0.0.4"));
}
