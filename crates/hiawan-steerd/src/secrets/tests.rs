use super::*;
use std::os::unix::fs::{symlink, OpenOptionsExt};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("hiawan-secret-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn put(path: &std::path::Path, text: &str, mode: u32) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    use std::io::Write;
    f.write_all(text.as_bytes()).unwrap();
}

#[test]
fn inline_values_pass_through() {
    assert_eq!(resolve("fptn:abc").unwrap(), "fptn:abc");
    assert_eq!(resolve("***REDACTED***").unwrap(), "***REDACTED***");
    assert_eq!(resolve("file:relative").unwrap(), "file:relative");
}

#[test]
fn file_ref_is_read_trimmed() {
    let d = temp_dir("ok");
    let path = d.join("key");
    put(&path, "secret\n", 0o600);
    let value = format!("file:{}", path.display());
    assert_eq!(resolve(&value).unwrap(), "secret");
}

#[test]
fn missing_empty_and_permissive_files_are_rejected() {
    let d = temp_dir("bad");
    let missing = format!("file:{}/missing", d.display());
    assert!(resolve(&missing).is_err());
    let empty = d.join("empty");
    put(&empty, "  \n", 0o600);
    assert!(resolve(&format!("file:{}", empty.display())).is_err());
    let open = d.join("open");
    put(&open, "secret", 0o644);
    assert!(resolve(&format!("file:{}", open.display())).is_err());
    let link = d.join("link");
    symlink(&open, &link).unwrap();
    assert!(resolve(&format!("file:{}", link.display())).is_err());
    let dir = format!("file:{}", d.display());
    assert!(resolve(&dir).is_err());
}

#[test]
fn names_paths_and_dir_checks() {
    assert!(valid_name("awg-awg0.key"));
    assert!(valid_name("fptn_fptn.token"));
    assert!(!valid_name(""));
    assert!(!valid_name("../escape"));
    assert!(!valid_name("a/b"));
    assert_eq!(
        file_path("fptn-main.token").as_deref(),
        Some("/etc/hiawan/secrets/fptn-main.token")
    );
    assert_eq!(file_path("../bad"), None);
    assert_eq!(
        path_in(std::path::Path::new("/tmp/base"), "awg.key").unwrap(),
        std::path::Path::new("/tmp/base/secrets/awg.key")
    );
    assert!(path_in(std::path::Path::new("/tmp/base"), "../bad").is_none());
    assert!(is_secret_file("/etc/hiawan/secrets/awg.key"));
    assert!(!is_secret_file("/etc/hiawan/spec.json"));
}
