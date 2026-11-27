//! Тесты подготовки DNS UDS: политика и владелец сокета.

use super::*;
use std::os::unix::fs::MetadataExt;
use std::time::{SystemTime, UNIX_EPOCH};

fn tmp_socket(tag: &str) -> (String, std::path::PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hiawan-dns-uds-{tag}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("dns.sock");
    (path.to_string_lossy().into_owned(), dir)
}

#[test]
fn dns_listener_binds_without_isolation() {
    let (socket, dir) = tmp_socket("plain");
    let iso = IsolationConfig::default();
    let listener = dns_listener(&socket, &[0], &[0], &iso).unwrap();
    assert!(Path::new(&socket).exists()); // Drop снимает сокет, проверяем до него.
    drop(listener);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn dns_listener_chowns_socket_when_isolation_enabled() {
    let (socket, dir) = tmp_socket("chown");
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let iso = IsolationConfig {
        enabled: true,
        dnsd_uid: uid,
        dnsd_gid: gid,
    };
    let listener = dns_listener(&socket, &[uid], &[], &iso).unwrap();
    let meta = fs::metadata(&socket).unwrap();
    assert_eq!(meta.uid(), uid);
    assert_eq!(meta.gid(), gid);
    drop(listener);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn dns_listener_reports_bind_and_chown_errors() {
    let iso = IsolationConfig::default();
    let err = dns_listener("/nonexistent/hiawan-dns.sock", &[], &[], &iso)
        .err()
        .unwrap();
    assert!(err.contains("DNS UDS"), "{err}");

    let (socket, dir) = tmp_socket("chown-err");
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let iso = IsolationConfig {
        enabled: true,
        dnsd_uid: uid.saturating_add(1),
        dnsd_gid: gid.saturating_add(1),
    };
    let err = dns_listener(&socket, &[], &[], &iso).err().unwrap();
    assert!(err.contains("chown"), "{err}");
    let _ = fs::remove_dir_all(dir);
}
