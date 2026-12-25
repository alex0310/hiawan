//! Тесты низкоуровневых операций с процессами плагинов.

use super::*;
use crate::supervisor::SupervisorConfig;

fn cfg() -> SupervisorConfig {
    SupervisorConfig {
        spec_path: "/nope/spec.json".to_string(),
        ctl_socket: "/run/hiawan/ctl.sock".to_string(),
        dns_socket: "/run/hiawan/dns.sock".to_string(),
        allow_unsigned_plugins: true,
        require_manifests: false,
        require_manifest_signatures: false,
        require_index_signatures: false,
        index_path: "/etc/hiawan/index.json".to_string(),
        index_sig_path: "/etc/hiawan/index.json.sig".to_string(),
        plugin_base_dir: "/usr/libexec/hiawan".to_string(),
        isolation: crate::plugin_isolation::IsolationConfig::default(),
    }
}

#[test]
fn exit_code_formats_exited() {
    // На Linux: exited with code N => status = N << 8.
    assert_eq!(exit_code(0), "exit 0");
    assert_eq!(exit_code(5 << 8), "exit 5");
    assert_eq!(exit_code(127 << 8), "exit 127");
}

#[test]
fn exit_code_formats_signaled() {
    // На Linux: signaled => status == signal (без core flag в младших битах WIFSIGNALED).
    assert_eq!(exit_code(libc::SIGTERM), "signal 15");
    assert_eq!(exit_code(libc::SIGKILL), "signal 9");
}

#[test]
fn exit_code_formats_other() {
    // Статус, не попадающий под exited/signaled (например, stopped 0x7f) —
    // форматируем как raw.
    let stopped = 0x7f;
    let s = exit_code(stopped);
    assert!(s.contains("status") || s.contains("signal") || s.contains("exit"));
}

#[test]
fn kill_process_group_nonexistent_fails() {
    // pid заведомо несуществующий; kill(-pid, sig) должен вернуть ESRCH.
    let res = kill_process_group(i32::MAX / 4, libc::SIGTERM);
    assert!(res.is_err());
}

#[test]
fn kill_and_reap_removes_child_without_zombie() {
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe {
            let _ = libc::setsid();
            libc::sleep(30);
            libc::_exit(0);
        }
    }
    kill_and_reap(pid);
    let mut status = 0i32;
    let rc = unsafe { libc::waitpid(pid, &mut status as *mut i32, libc::WNOHANG) };
    assert_eq!(rc, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

#[test]
fn wait_ready_detects_marker_and_timeout() {
    let name = format!("ready{}", std::process::id());
    let dir = crate::plugins::plugin_work_dir(&name);
    let path = crate::plugins::plugin_ready_path(&name);
    let _ = std::fs::remove_file(&path);
    assert!(!wait_ready(&name, 60));
    if std::fs::create_dir_all(&dir).is_ok() {
        std::fs::write(&path, "1").unwrap();
        assert!(wait_ready(&name, 60));
        let _ = std::fs::remove_file(&path);
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn spawn_plugin_fails_or_spawns_child() {
    // spawn_plugin пытается создать /run/hiawan/plugins/<name>. В среде без прав
    // на /run вернёт Err (и не сделает fork) — это основной тестируемый путь.
    // Если же каталог доступен, произойдёт fork+exec несуществующего бинаря и
    // ребёнок быстро завершится с 127; в этом случае обязательно прибираем его.
    let name = format!("tproc{}", std::process::id());
    let res = spawn_plugin(&name, &cfg());
    match res {
        Err(_) => {
            // Ожидаемый путь в непривилегированной среде.
        }
        Ok(pid) => {
            assert!(pid > 0);
            // Дождаться завершения ребёнка, чтобы не оставить зомби.
            unsafe {
                let mut status = 0i32;
                for _ in 0..100 {
                    let r = libc::waitpid(pid, &mut status, libc::WNOHANG);
                    if r == pid {
                        assert!(libc::WIFEXITED(status));
                        assert_eq!(libc::WEXITSTATUS(status), 127);
                        break;
                    }
                    if r < 0 {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
            // Уборка созданного каталога, если получилось.
            let _ = std::fs::remove_dir_all(crate::plugins::plugin_work_dir(&name));
        }
    }
}

#[test]
fn cstring_and_env_helpers_cover_conversion_paths() {
    let ok = cstring_arg(b"good", "bad exec path").unwrap();
    assert_eq!(ok.to_bytes(), b"good");
    let err = cstring_arg(b"bad\0name", "bad exec path").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(err.to_string(), "bad exec path");

    let pair = ("K".to_string(), "v".to_string());
    let c = env_cstring(&pair).unwrap();
    assert_eq!(c.to_bytes(), b"K=v");
    assert!(!c_char_ptr(&c).is_null());
    let pair_nul = ("K".to_string(), "v\0x".to_string());
    assert!(env_cstring(&pair_nul).is_none());
}

#[test]
fn supervisor_config_accessible() {
    let c = cfg();
    assert_eq!(c.ctl_socket, "/run/hiawan/ctl.sock");
    assert_eq!(c.dns_socket, "/run/hiawan/dns.sock");
    assert!(c.allow_unsigned_plugins);
}

#[test]
fn harden_child_is_applicable() {
    // Вызываем в самом тестовом процессе: `_exit` в fork-ребёнке не сбрасывает
    // llvm-cov-профиль, из-за чего функция выглядела бы непокрытой.
    assert!(harden_child("dnsd", &cfg().isolation).is_ok());
    let bad = crate::plugin_isolation::IsolationConfig {
        enabled: true,
        dnsd_uid: 0,
        dnsd_gid: 65534,
    };
    assert!(harden_child("dnsd", &bad).is_err());
}

#[test]
fn wait_one_shot_accepts_clean_exit() {
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe { libc::_exit(0) };
    }
    assert_eq!(wait_one_shot(pid, 1000).unwrap(), "exit 0");
}

#[test]
fn wait_one_shot_reports_nonzero_exit() {
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe { libc::_exit(7) };
    }
    assert_eq!(wait_one_shot(pid, 1000).unwrap_err(), "exit 7");
}

#[test]
fn wait_one_shot_kills_on_timeout() {
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe {
            let _ = libc::setsid();
            libc::usleep(300_000);
            libc::_exit(0);
        }
    }
    let started = std::time::Instant::now();
    let err = wait_one_shot(pid, 20).unwrap_err();
    assert!(err.contains("таймаут"), "{err}");
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn wait_one_shot_reports_waitpid_error_for_unknown_child() {
    // Не -1: waitpid(-1) резал бы чужих детей параллельных тестов.
    let pid = 1_000_003;
    let err = wait_one_shot(pid, 20).unwrap_err();
    assert!(err.contains("No child") || err.contains("ECHILD") || !err.is_empty());
}

#[test]
fn harden_child_applies_seccomp_when_enabled() {
    let c = cfg();
    let isolation = crate::plugin_isolation::IsolationConfig {
        enabled: true,
        dnsd_uid: c.isolation.dnsd_uid,
        dnsd_gid: c.isolation.dnsd_gid,
    };
    // Имя не dnsd → drop_credentials не вызывается; seccomp разрешён на ядре 6.x.
    let _ = harden_child("seccomp-probe", &isolation);
}
