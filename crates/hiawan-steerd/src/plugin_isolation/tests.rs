//! Тесты политики изоляции плагинов.

use super::*;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hiawan-isolation-{tag}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn isolation_config_defaults_are_disabled_and_non_root() {
    let cfg = IsolationConfig::default();
    assert!(!cfg.enabled);
    assert_eq!(cfg.dnsd_uid, 65534);
    assert_eq!(cfg.dnsd_gid, 65534);
    assert_eq!(cfg, IsolationConfig::default());
}

#[test]
fn isolation_config_validates_identity() {
    let ok = IsolationConfig::default();
    assert_eq!(ok.validate(), Ok(()));
    let disabled_root = IsolationConfig {
        enabled: false,
        dnsd_uid: 0,
        dnsd_gid: 0,
    };
    assert_eq!(disabled_root.validate(), Ok(()));
    let bad = IsolationConfig {
        enabled: true,
        dnsd_uid: 0,
        dnsd_gid: 65534,
    };
    assert_eq!(bad.validate(), Err(IsolationError::BadIdentity));
    let bad_gid = IsolationConfig {
        enabled: true,
        dnsd_uid: 65534,
        dnsd_gid: 0,
    };
    assert_eq!(bad_gid.validate(), Err(IsolationError::BadIdentity));
    assert!(bad.validate().unwrap_err().to_string().contains("root"));
}

#[test]
fn drop_target_is_only_dnsd_and_only_when_enabled() {
    let disabled = IsolationConfig::default();
    assert_eq!(disabled.drop_for(DNSD_PLUGIN), None);
    let enabled = IsolationConfig {
        enabled: true,
        dnsd_uid: 1234,
        dnsd_gid: 4321,
    };
    assert_eq!(enabled.drop_for(DNSD_PLUGIN), Some((1234, 4321)));
    assert_eq!(enabled.drop_for("fptn"), None);
    assert_eq!(enabled.drop_for("awg"), None);
}

#[test]
fn error_display_covers_all_variants() {
    assert!(IsolationError::BadIdentity.to_string().contains("root"));
    assert!(IsolationError::UnsupportedArch
        .to_string()
        .contains("архитектура"));
    assert!(IsolationError::Seccomp("test").to_string().contains("test"));
}

#[test]
fn bpf_filter_has_arch_guard_and_valid_jumps() {
    let prog = build_filter().unwrap();
    let allow_ret = 3 + DENIED_SYSCALLS.len();
    let deny_ret = allow_ret + 1;
    assert_eq!(prog.len(), deny_ret + 1);
    assert_eq!(
        prog[0].code as u32,
        libc::BPF_LD | libc::BPF_W | libc::BPF_ABS
    );
    assert_eq!(
        prog[0].k as usize,
        std::mem::offset_of!(libc::seccomp_data, arch)
    );
    assert_eq!(prog[1].k, audit_arch().unwrap());
    assert_eq!(
        prog[1].jf as usize + 2,
        deny_ret,
        "несовпадение архитектуры должно идти на отказ"
    );
    for (i, nr) in DENIED_SYSCALLS.iter().enumerate() {
        let insn = &prog[3 + i];
        assert_eq!(insn.k, *nr as u32);
        assert_eq!(3 + i + 1 + insn.jt as usize, deny_ret);
    }
    assert_eq!(prog[allow_ret].k, libc::SECCOMP_RET_ALLOW);
    assert_eq!(prog[deny_ret].code as u32, libc::BPF_RET | libc::BPF_K);
    assert_eq!(
        prog[deny_ret].k,
        libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0x0000_ffff)
    );
}

#[test]
fn seccomp_filter_denies_dangerous_syscalls() {
    // Фильтр и no_new_privs в Linux — свойства потока: ограничивается только
    // этот тестовый поток, остальные потоки раннера остаются без фильтра.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
        0
    );
    install_seccomp().unwrap();
    // keyctl с несуществующей командой без фильтра вернул бы EINVAL; seccomp
    // обязан вернуть EPERM до проверки аргументов ядром.
    let rc = unsafe { libc::syscall(libc::SYS_keyctl, 0, 0, 0, 0, 0) };
    assert_eq!(rc, -1);
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
}

#[test]
fn drop_credentials_to_same_ids_is_allowed() {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    drop_credentials(uid, gid).unwrap();
    assert_eq!(unsafe { libc::getuid() }, uid);
    assert_eq!(unsafe { libc::getgid() }, gid);
}

#[test]
fn chown_path_sets_owner_and_rejects_nul() {
    let dir = tmpdir("chown");
    let file = dir.join("file");
    fs::write(&file, b"x").unwrap();
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    chown_path(&file, uid, gid).unwrap();
    let meta = fs::metadata(&file).unwrap();
    assert_eq!(meta.uid(), uid);
    assert_eq!(meta.gid(), gid);
    assert!(chown_path(Path::new("bad\0path"), uid, gid).is_err());
    let _ = fs::remove_dir_all(dir);
}
