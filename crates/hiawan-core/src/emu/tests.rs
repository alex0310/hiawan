//! Unit-тесты контракта эмуляторных профилей (§18).

use super::*;
use alloc::string::ToString;
use alloc::vec;

fn user_profile() -> EmuProfile {
    EmuProfile {
        id: "mipsel-24kc".to_string(),
        backend: EmuBackend::QemuUser,
        target: "mipsel-unknown-linux-musl".to_string(),
        machine: None,
        cpu: Some("24Kc".to_string()),
        kernel: None,
        rootfs: None,
        serial: None,
        timeout_s: Some(60),
        expected_uart: vec!["hiawan: ready".to_string()],
        cmd: Some("cargo test --target mipsel-unknown-linux-musl".to_string()),
    }
}

#[test]
fn parse_profile_success() {
    let json = r#"{
      "id":"mipsel-24kc","backend":"qemu-user","target":"mipsel-unknown-linux-musl",
      "cpu":"24Kc","timeout_s":60,"expected_uart":["hiawan: ready"]
    }"#;
    let p = parse_profile(json).unwrap();
    assert_eq!(p.backend, EmuBackend::QemuUser);
    assert_eq!(p.timeout_s, Some(60));
    assert_eq!(p.expected_uart, vec!["hiawan: ready".to_string()]);
    assert!(p.machine.is_none());
}

#[test]
fn parse_profile_rejects_unknown_key() {
    let json = r#"{"id":"x","backend":"qemu-user","target":"t","typo":1}"#;
    assert!(parse_profile(json).is_err());
}

#[test]
fn parse_profile_rejects_unknown_backend() {
    let json = r#"{"id":"x","backend":"magic","target":"t"}"#;
    assert!(parse_profile(json).is_err());
}

#[test]
fn backend_binary_mapping() {
    assert_eq!(backend_binary(EmuBackend::QemuSystem), "qemu-system-mipsel");
    assert_eq!(backend_binary(EmuBackend::QemuUser), "qemu-mipsel-static");
    assert_eq!(backend_binary(EmuBackend::LabWired), "labwired");
}

#[test]
fn system_backend_depends_on_target() {
    assert_eq!(
        backend_binary_for(EmuBackend::QemuSystem, "aarch64-generic"),
        "qemu-system-aarch64"
    );
    assert_eq!(
        backend_binary_for(EmuBackend::QemuSystem, "armsr/armv8"),
        "qemu-system-aarch64"
    );
    assert_eq!(
        backend_binary_for(EmuBackend::QemuSystem, "mipsel_24kc"),
        "qemu-system-mipsel"
    );
    assert_eq!(
        backend_binary_for(EmuBackend::QemuUser, "aarch64-generic"),
        "qemu-mipsel-static"
    );
    assert_eq!(
        backend_binary_for(EmuBackend::LabWired, "aarch64-generic"),
        "labwired"
    );
}

#[test]
fn arm64_system_profile_requires_qemu_aarch64() {
    let mut p = user_profile();
    p.id = "aarch64-armvirt-system".to_string();
    p.backend = EmuBackend::QemuSystem;
    p.target = "aarch64_generic".to_string();
    p.kernel = Some("emu/images/aarch64-kernel.bin".to_string());
    p.rootfs = Some("emu/images/aarch64-rootfs.cpio.gz".to_string());
    assert_eq!(
        validate_profile(&p, &["qemu-system-mipsel"]),
        Err(EmuError::BackendUnavailable(
            "qemu-system-aarch64".to_string()
        ))
    );
    assert_eq!(validate_profile(&p, &["qemu-system-aarch64"]), Ok(()));
}

#[test]
fn error_display_for_all_variants() {
    assert_eq!(
        EmuError::UnknownBackend("magic".to_string()).to_string(),
        "неизвестный backend 'magic'"
    );
    assert_eq!(EmuError::EmptyId.to_string(), "пустой id профиля");
    assert_eq!(EmuError::EmptyTarget.to_string(), "пустой target профиля");
    assert!(EmuError::LabWiredNotForLinux("mcu".to_string())
        .to_string()
        .contains("не симулирует Linux-роутер"));
    assert!(
        EmuError::BackendUnavailable("qemu-mipsel-static".to_string())
            .to_string()
            .contains("НЕ пройдена")
    );
    assert_eq!(
        EmuError::SystemProfileIncomplete("m".to_string()).to_string(),
        "system-профиль 'm': нужны kernel и rootfs"
    );
}

#[test]
fn valid_user_profile_passes_when_qemu_available() {
    let available = ["qemu-mipsel-static", "qemu-system-mipsel"];
    assert_eq!(validate_profile(&user_profile(), &available), Ok(()));
}

#[test]
fn missing_emulator_is_error_not_ok() {
    let err = validate_profile(&user_profile(), &[]).unwrap_err();
    assert_eq!(
        err,
        EmuError::BackendUnavailable("qemu-mipsel-static".to_string())
    );
}

#[test]
fn empty_id_and_target_rejected() {
    let mut p = user_profile();
    p.id = String::new();
    assert_eq!(
        validate_profile(&p, &["qemu-mipsel-static"]),
        Err(EmuError::EmptyId)
    );
    let mut p2 = user_profile();
    p2.target = String::new();
    assert_eq!(
        validate_profile(&p2, &["qemu-mipsel-static"]),
        Err(EmuError::EmptyTarget)
    );
}

#[test]
fn labwired_rejected_even_if_binary_present() {
    let mut p = user_profile();
    p.id = "nrf52840_dkon".to_string();
    p.backend = EmuBackend::LabWired;
    assert_eq!(
        validate_profile(&p, &["labwired"]),
        Err(EmuError::LabWiredNotForLinux("nrf52840_dkon".to_string()))
    );
}

#[test]
fn system_profile_requires_kernel_and_rootfs() {
    let mut p = user_profile();
    p.backend = EmuBackend::QemuSystem;
    assert_eq!(
        validate_profile(&p, &["qemu-system-mipsel"]),
        Err(EmuError::SystemProfileIncomplete("mipsel-24kc".to_string()))
    );
    p.kernel = Some("vmlinux".to_string());
    p.rootfs = Some("rootfs.cpio".to_string());
    assert_eq!(validate_profile(&p, &["qemu-system-mipsel"]), Ok(()));
}

#[test]
fn emu_cli_commands_are_minimal_and_stable() {
    assert_eq!(EMU_COMMANDS, ["list", "check", "run", "trace"]);
    assert_eq!(EMU_UART_LOG, "emu/artifacts/uart.log");
    let u = emu_cli_usage();
    for c in EMU_COMMANDS {
        assert!(u.contains(c));
    }
    assert!(u.contains("--json"));
    assert!(!u.contains("gdb-stub"));
    assert!(!u.contains("compare-trace"));
}

#[test]
fn emu_report_json_and_exit_code() {
    let ok = render_emu_report(
        "aarch64-virt",
        "qemu-user",
        "aarch64-unknown-linux-musl",
        77,
        0,
        190,
        4_900_000,
    );
    assert!(ok.ok);
    assert_eq!(ok.exit_code(), 0);
    let json = ok.to_json();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["profile"], "aarch64-virt");
    assert_eq!(v["tests"], 77);
    assert_eq!(v["rss_bytes"], 4_900_000);
    assert_eq!(v["uart_log_path"], EMU_UART_LOG);
    assert!(ok.render_cli().contains("OK"));

    let bad = render_emu_report("p", "qemu-user", "t", 10, 1, 5, 0);
    assert!(!bad.ok);
    assert_eq!(bad.exit_code(), 1);
    assert!(bad.render_cli().contains("FAIL"));
    let zero = render_emu_report("p", "qemu-user", "t", 0, 0, 0, 0);
    assert!(!zero.ok, "пустой прогон не может быть успешным");
}

#[test]
fn validate_all_counts_profiles_or_fails() {
    let available = ["qemu-mipsel-static", "qemu-system-mipsel"];
    let mut second = user_profile();
    second.id = "aarch64-virt".to_string();
    second.backend = EmuBackend::QemuSystem;
    second.kernel = Some("Image".to_string());
    second.rootfs = Some("rootfs.ext4".to_string());
    assert_eq!(validate_all(&[user_profile(), second], &available), Ok(2));
    assert_eq!(
        validate_all(&[user_profile()], &[]),
        Err(EmuError::BackendUnavailable(
            "qemu-mipsel-static".to_string()
        ))
    );
    assert_eq!(validate_all(&[], &available), Ok(0));
}
