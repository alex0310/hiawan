use super::*;
use crate::config::config_tests::{base, parse};
use std::os::unix::fs::PermissionsExt;

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("hiawan-awg-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn system_runner_resolves_sbin_without_path() {
    assert_eq!(SystemRunner::resolve("/custom/ip"), "/custom/ip");
    assert_eq!(
        SystemRunner::resolve("no-such-hiawan-binary"),
        "no-such-hiawan-binary"
    );
    let resolved = SystemRunner::resolve("sh");
    assert!(resolved.starts_with('/'), "{resolved}");
}

#[test]
fn output_helpers() {
    assert!(CmdOutput::ok().success());
    assert_eq!(CmdOutput::ok().status, 0);
    let bad = CmdOutput {
        status: 2,
        stdout: String::new(),
        stderr: "x".into(),
    };
    assert!(!bad.success());
    assert_eq!(bad.clone(), bad);
}

#[test]
fn secret_file_is_0600() {
    let dir = tmpdir("secret");
    let path = write_secret_file(&dir, "awg0.conf", "PrivateKey = secret\n").unwrap();
    assert_eq!(path, dir.join("awg0.conf"));
    assert_eq!(fs::read_to_string(&path).unwrap(), "PrivateKey = secret\n");
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
}

#[test]
fn system_runner_executes_command() {
    let out = SystemRunner.run(&argv(&["/bin/echo", "hi"])).unwrap();
    assert!(out.success());
    assert!(out.stdout.contains("hi"));
    assert!(SystemRunner.run(&[]).is_err());
}

#[test]
fn up_uses_kmod_and_never_puts_secrets_in_argv() {
    let dir = tmpdir("up");
    let runner = MockRunner::with_results(vec![CmdOutput::ok(); 7]);
    let cfg = parse(&base()).unwrap();
    let path = up(&runner, &cfg, &dir).unwrap();
    assert_eq!(path, dir.join("awg0.conf"));
    let calls = runner.calls();
    assert_eq!(calls.len(), 7);
    assert_eq!(calls[0], argv(&["ip", "link", "del", "dev", "awg0"]));
    assert_eq!(
        calls[1],
        argv(&["ip", "link", "add", "dev", "awg0", "type", "amneziawg"])
    );
    assert_eq!(calls[2][0], "awg");
    assert_eq!(calls[2][1], "setconf");
    assert_eq!(calls[2][2], "awg0");
    assert_eq!(
        calls[3],
        argv(&["ip", "link", "set", "dev", "awg0", "mtu", "1280"])
    );
    assert_eq!(
        calls[4],
        argv(&[
            "ip",
            "addr",
            "add",
            "10.7.0.2/32",
            "dev",
            "awg0",
            "noprefixroute"
        ])
    );
    assert_eq!(
        calls[5],
        argv(&[
            "ip",
            "addr",
            "add",
            "fd00::2/128",
            "dev",
            "awg0",
            "noprefixroute"
        ])
    );
    assert_eq!(calls[6], argv(&["ip", "link", "set", "dev", "awg0", "up"]));
    assert!(!calls.iter().flatten().any(|a| a.contains(&cfg.private_key)));
    let body = fs::read_to_string(&path).unwrap();
    assert!(body.contains(&cfg.private_key));
}

#[test]
fn up_rolls_back_on_setconf_failure() {
    let dir = tmpdir("rollback");
    let runner = MockRunner::with_results(vec![
        CmdOutput::ok(),
        CmdOutput::ok(),
        CmdOutput {
            status: 1,
            stdout: String::new(),
            stderr: "bad config".into(),
        },
        CmdOutput::ok(),
    ]);
    let err = up(&runner, &parse(&base()).unwrap(), &dir).unwrap_err();
    assert!(err.contains("bad config"));
    assert_eq!(runner.calls().len(), 4);
    assert_eq!(
        runner.calls()[0],
        argv(&["ip", "link", "del", "dev", "awg0"])
    );
    assert_eq!(
        runner.calls()[3],
        argv(&["ip", "link", "del", "dev", "awg0"])
    );
    assert!(!dir.join("awg0.conf").exists());
}

#[test]
fn up_rolls_back_on_link_configuration_failure() {
    let dir = tmpdir("linkfail");
    let runner = MockRunner::with_results(vec![
        CmdOutput::ok(),
        CmdOutput::ok(),
        CmdOutput::ok(),
        CmdOutput::ok(),
        CmdOutput {
            status: 1,
            stdout: String::new(),
            stderr: "RTNETLINK answers: File exists".into(),
        },
        CmdOutput::ok(),
    ]);
    let err = up(&runner, &parse(&base()).unwrap(), &dir).unwrap_err();
    assert!(err.contains("File exists"), "{err}");
    assert_eq!(runner.calls().len(), 6);
    assert_eq!(
        runner.calls()[5],
        argv(&["ip", "link", "del", "dev", "awg0"])
    );
    assert!(!dir.join("awg0.conf").exists());
}

#[test]
fn up_cleans_up_on_add_failure() {
    let dir = tmpdir("addfail");
    let runner = MockRunner::with_results(vec![
        CmdOutput::ok(),
        CmdOutput {
            status: 1,
            stdout: String::new(),
            stderr: "RTNETLINK answers: File exists".into(),
        },
    ]);
    assert!(up(&runner, &parse(&base()).unwrap(), &dir)
        .unwrap_err()
        .contains("File exists"));
    assert_eq!(runner.calls().len(), 2);
    assert!(!dir.join("awg0.conf").exists());
}

#[test]
fn up_never_falls_back_to_userspace() {
    let dir = tmpdir("nomodule");
    let runner = MockRunner::with_results(vec![
        CmdOutput::ok(),
        CmdOutput {
            status: 1,
            stdout: String::new(),
            stderr: "Error: Unknown device type.".into(),
        },
    ]);
    let err = up(&runner, &parse(&base()).unwrap(), &dir).unwrap_err();
    assert!(err.contains("userspace-fallback запрещён"));
    assert_eq!(runner.calls().len(), 2);
}

#[test]
fn down_removes_interface_and_secret() {
    let dir = tmpdir("down");
    fs::write(dir.join("awg0.conf"), "secret").unwrap();
    let runner = MockRunner::with_results(vec![CmdOutput::ok()]);
    assert!(down(&runner, "awg0", &dir).unwrap());
    assert_eq!(
        runner.calls()[0],
        argv(&["ip", "link", "del", "dev", "awg0"])
    );
    assert!(!dir.join("awg0.conf").exists());

    let missing = MockRunner::with_results(vec![CmdOutput {
        status: 1,
        stdout: String::new(),
        stderr: "Cannot find device \"awg0\"".into(),
    }]);
    assert!(!down(&missing, "awg0", &dir).unwrap());
}

#[test]
fn down_reports_errors() {
    let runner = MockRunner::with_results(vec![CmdOutput {
        status: 1,
        stdout: String::new(),
        stderr: " Operation not permitted".into(),
    }]);
    assert!(down(&runner, "awg0", &tmpdir("downerr"))
        .unwrap_err()
        .contains("not permitted"));
}

#[test]
fn status_reports_presence() {
    let up = MockRunner::with_results(vec![CmdOutput::ok()]);
    assert!(status(&up, "awg0").unwrap());
    assert_eq!(up.calls()[0], argv(&["ip", "link", "show", "dev", "awg0"]));
    let absent = MockRunner::with_results(vec![CmdOutput {
        status: 1,
        stdout: String::new(),
        stderr: "No such device".into(),
    }]);
    assert!(!status(&absent, "awg0").unwrap());
    let bad = MockRunner::with_results(vec![CmdOutput {
        status: 2,
        stdout: String::new(),
        stderr: "failed".into(),
    }]);
    assert!(status(&bad, "awg0").unwrap_err().contains("failed"));
}

#[test]
fn rollback_ignores_runner_errors() {
    struct Fail;
    impl CmdRunner for Fail {
        fn run(&self, _: &[String]) -> io::Result<CmdOutput> {
            Err(io::Error::other("fail"))
        }
    }
    rollback(&Fail, "awg0");
}

#[test]
fn runner_failure_from_ip_is_propagated() {
    struct Fail;
    impl CmdRunner for Fail {
        fn run(&self, _: &[String]) -> io::Result<CmdOutput> {
            Err(io::Error::new(io::ErrorKind::NotFound, "no ip"))
        }
    }
    let dir = tmpdir("ioerr");
    assert!(up(&Fail, &parse(&base()).unwrap(), &dir)
        .unwrap_err()
        .contains("no ip"));
    assert!(down(&Fail, "awg0", &dir).unwrap_err().contains("no ip"));
    assert!(status(&Fail, "awg0").unwrap_err().contains("no ip"));
}

#[test]
fn up_reports_secret_file_write_failure() {
    let dir = tmpdir("bad-secret-dir");
    let file = dir.join("not-a-directory");
    fs::write(&file, "blocker").unwrap();
    let err = up(&MockRunner::default(), &parse(&base()).unwrap(), &file).unwrap_err();
    assert!(err.contains("0600"), "{err}");
}

#[test]
fn setconf_io_error_rolls_back_with_same_runner() {
    struct FailOnSetconf(std::cell::Cell<usize>);
    impl CmdRunner for FailOnSetconf {
        fn run(&self, _: &[String]) -> io::Result<CmdOutput> {
            let n = self.0.get();
            self.0.set(n + 1);
            if n < 2 {
                Ok(CmdOutput::ok())
            } else {
                Err(io::Error::other("setconf failed"))
            }
        }
    }
    let dir = tmpdir("setconf-ioerr");
    let runner = FailOnSetconf(std::cell::Cell::new(0));
    let err = up(&runner, &parse(&base()).unwrap(), &dir).unwrap_err();
    assert!(err.contains("setconf failed"), "{err}");
    assert!(!dir.join("awg0.conf").exists());
}
