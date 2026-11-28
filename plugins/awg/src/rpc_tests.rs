use super::*;
use crate::config::config_tests::base;
use crate::runner::{CmdOutput, MockRunner};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn unique_dir(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("hiawan-awg-{}-{}-{}", name, std::process::id(), n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn server(results: Vec<CmdOutput>) -> AwgServer<MockRunner> {
    AwgServer::with_timeout(
        MockRunner::with_results(results),
        unique_dir("rpc"),
        Duration::from_secs(1),
    )
}

fn up_request() -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"awg.up\",\"params\":{}}}",
        base()
    )
}

fn parse_reply(line: &str) -> (Option<u64>, Option<i32>, String) {
    let v = json::parse(line).unwrap();
    let id = v.get("id").and_then(|x| x.as_u64());
    let code = match v.get("error").and_then(|e| e.get("code")) {
        Some(JVal::Num(n)) => Some(*n as i32),
        _ => None,
    };
    let text = match v
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(|x| x.as_str())
    {
        Some(m) => m.to_string(),
        None => format!("{:?}", v.get("result")),
    };
    (id, code, text)
}

#[test]
fn rejects_bad_envelope() {
    let mut s = server(vec![]);
    let cases = [
        ("{", -32700),
        (r#"{"jsonrpc":"1.0","id":1,"method":"awg.status"}"#, -32600),
        (r#"{"jsonrpc":"2.0","id":1}"#, -32600),
        (r#"{"jsonrpc":"2.0","method":"awg.status"}"#, -32600),
        (r#"{"jsonrpc":"2.0","id":9,"method":"awg.nope"}"#, -32601),
    ];
    for (line, code) in cases {
        let reply = s.handle_line(line).unwrap();
        let (_, got, _) = parse_reply(&reply);
        assert_eq!(got, Some(code), "{line} -> {reply}");
    }
    assert!(s.handle_line("").unwrap().contains("-32700"));
}

#[test]
fn up_success_and_failure() {
    let mut s = server(vec![CmdOutput::ok(); 7]);
    let reply = s.handle_line(&up_request()).unwrap();
    let (id, code, text) = parse_reply(&reply);
    assert_eq!(id, Some(7));
    assert_eq!(code, None);
    assert!(text.contains("awg0"));
    assert!(text.contains("amneziawg"));
    assert!(text.contains("0600"));
    assert_eq!(s.iface(), Some("awg0"));

    let mut s = server(vec![]);
    let bad = up_request().replace("\"iface\":\"awg0\"", "\"iface\":\"bad iface\"");
    let (_, code, text) = parse_reply(&s.handle_line(&bad).unwrap());
    assert_eq!(code, Some(-32602));
    assert!(text.contains("iface"));

    let mut s = server(vec![
        CmdOutput::ok(),
        CmdOutput {
            status: 1,
            stdout: String::new(),
            stderr: "Unknown device type".into(),
        },
    ]);
    let (_, code, text) = parse_reply(&s.handle_line(&up_request()).unwrap());
    assert_eq!(code, Some(-32000));
    assert!(text.contains("userspace-fallback"));
}

#[test]
fn down_uses_saved_or_explicit_iface() {
    let mut s = server(vec![CmdOutput::ok(); 8]);
    assert!(s.handle_line(&up_request()).unwrap().contains("\"result\""));
    let reply = s
        .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"awg.down","params":{}}"#)
        .unwrap();
    assert!(reply.contains("\"removed\":true"));
    assert_eq!(s.iface(), None);

    let mut s = server(vec![CmdOutput::ok()]);
    let reply = s
        .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"awg.down","params":{"iface":"wg9"}}"#)
        .unwrap();
    assert!(reply.contains("\"removed\":true"));
    assert_eq!(s.runner.calls()[0][4], "wg9");

    let mut s = server(vec![]);
    let reply = s
        .handle_line(r#"{"jsonrpc":"2.0","id":4,"method":"awg.down"}"#)
        .unwrap();
    assert!(parse_reply(&reply).1 == Some(-32602));
}

#[test]
fn status_states() {
    let mut s = server(vec![]);
    let reply = s
        .handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"awg.status"}"#)
        .unwrap();
    assert!(reply.contains("idle"));

    let mut s = server(vec![CmdOutput::ok()]);
    let reply = s
        .handle_line(r#"{"jsonrpc":"2.0","id":2,"method":"awg.status","params":{"iface":"awg0"}}"#)
        .unwrap();
    assert!(reply.contains("\"state\":\"up\""));

    let mut s = server(vec![CmdOutput {
        status: 1,
        stdout: String::new(),
        stderr: "No such device".into(),
    }]);
    let reply = s
        .handle_line(r#"{"jsonrpc":"2.0","id":3,"method":"awg.status","params":{"iface":"awg0"}}"#)
        .unwrap();
    assert!(reply.contains("\"state\":\"absent\""));

    let mut s = server(vec![CmdOutput {
        status: 2,
        stdout: String::new(),
        stderr: "oops".into(),
    }]);
    let reply = s
        .handle_line(r#"{"jsonrpc":"2.0","id":4,"method":"awg.status","params":{"iface":"awg0"}}"#)
        .unwrap();
    assert_eq!(parse_reply(&reply).1, Some(-32000));
}

#[test]
fn null_id_and_escaping() {
    assert!(ok_resp(None, "{}").contains("\"id\":null"));
    assert!(err_resp(None, -1, "x").contains("\"id\":null"));
    assert_eq!(escape("a\"b\\c\n\r\t\u{1}"), "a\\\"b\\\\c\\n\\r\\t\\u0001");
    let mut s = server(vec![]);
    let reply = s
        .handle_line(r#"{"jsonrpc":"2.0","id":null,"method":"awg.status"}"#)
        .unwrap();
    assert!(reply.contains("idle"));
}

#[test]
fn deadline_is_enforced() {
    let s = server(vec![]);
    assert!(!s.expired());
    let fast = AwgServer::with_timeout(
        MockRunner::default(),
        s.run_dir.clone(),
        Duration::from_millis(0),
    );
    assert!(fast.expired());
}

#[test]
fn serve_answers_rpc_and_clears_ready() {
    let dir = unique_dir("serve");
    let sock = dir.join("awg.sock");
    let client_sock = sock.clone();
    let client = std::thread::spawn(move || {
        // Не фиксированный sleep: под нагрузкой сервер может успеть позже.
        let ready = hiawan_plugin_sdk::ready::marker_path(&client_sock.to_string_lossy());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !ready.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(ready.exists(), "ready marker missing");
        let mut stream = UnixStream::connect(&client_sock).unwrap();
        stream.write_all(up_request().as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.flush().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        line
    });
    let mut s = AwgServer::with_timeout(
        MockRunner::with_results(vec![CmdOutput::ok(); 7]),
        dir.clone(),
        Duration::from_millis(400),
    );
    s.serve(&sock).unwrap();
    let reply = client.join().unwrap();
    assert!(reply.contains("\"result\""));
    assert!(reply.contains("awg0"));
    assert!(!hiawan_plugin_sdk::ready::marker_path(&sock.to_string_lossy()).exists());
}
