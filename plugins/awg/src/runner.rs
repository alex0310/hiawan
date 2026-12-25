//! Исполнение kmod-команд через инъектируемый runner.
//!
//! Плагин НИКОГДА не запускает userspace-VPN и не пишет секреты в argv:
//! конфиг `awg setconf` передаётся путём к файлу 0600. Ошибка middle-step
//! откатывается удалением созданного интерфейса.

use crate::config::AwgConfig;
use std::fs;
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::string::String;
use std::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn ok() -> Self {
        CmdOutput {
            status: 0,
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    pub fn success(&self) -> bool {
        self.status == 0
    }
}

pub trait CmdRunner {
    fn run(&self, argv: &[String]) -> io::Result<CmdOutput>;
}

#[derive(Debug, Default)]
pub struct SystemRunner;

impl SystemRunner {
    /// `steerd` запускает плагины с минимальным окружением без `PATH`.
    /// `execvp` в этом случае ищет только `/bin:/usr/bin`, а `ip` и `awg`
    /// в OpenWrt лежат в `/sbin` и `/usr/sbin`. Разрешаем абсолютные пути заранее.
    pub fn resolve(prog: &str) -> String {
        if prog.contains('/') {
            return prog.to_string();
        }
        for dir in ["/sbin", "/usr/sbin", "/bin", "/usr/bin"] {
            let candidate = format!("{dir}/{prog}");
            if Path::new(&candidate).is_file() {
                return candidate;
            }
        }
        prog.to_string()
    }
}

impl CmdRunner for SystemRunner {
    fn run(&self, argv: &[String]) -> io::Result<CmdOutput> {
        let (prog, args) = argv
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty command"))?;
        let out = Command::new(Self::resolve(prog)).args(args).output()?;
        Ok(CmdOutput {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Тестовый runner: записывает вызовы и возвращает запрограммированные ответы.
#[derive(Debug, Default)]
pub struct MockRunner {
    calls: std::cell::RefCell<Vec<Vec<String>>>,
    results: std::cell::RefCell<Vec<CmdOutput>>,
}

impl MockRunner {
    pub fn with_results(results: Vec<CmdOutput>) -> Self {
        MockRunner {
            calls: std::cell::RefCell::new(Vec::new()),
            results: std::cell::RefCell::new(results),
        }
    }

    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.borrow().clone()
    }
}

impl CmdRunner for MockRunner {
    fn run(&self, argv: &[String]) -> io::Result<CmdOutput> {
        self.calls.borrow_mut().push(argv.to_vec());
        Ok(self.results.borrow_mut().remove(0))
    }
}

/// Атомарная запись конфига с режимом 0600 до появления имени файла.
pub fn write_secret_file(dir: &Path, name: &str, body: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let final_path = dir.join(name);
    let tmp = dir.join(format!("{name}.tmp.{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    io::Write::write_all(&mut file, body.as_bytes())?;
    io::Write::flush(&mut file)?;
    fs::rename(&tmp, &final_path)?;
    Ok(final_path)
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_string()).collect()
}

/// Поднять интерфейс строго через kmod. Возвращает путь конфига (0600).
pub fn up<R: CmdRunner>(runner: &R, cfg: &AwgConfig, dir: &Path) -> Result<PathBuf, String> {
    let body = crate::config::render_config(cfg);
    let cfg_path = write_secret_file(dir, &format!("{}.conf", cfg.iface), &body)
        .map_err(|e| format!("не записан 0600-конфиг: {e}"))?;

    // Идемпотентность: повторный `awg.up` снимает прежний интерфейс до add.
    // Отсутствующий интерфейс не трогаем: `ip link del` на нём на холодной
    // вспышке mipsel может занять секунды и съесть таймаут one-shot.
    if Path::new("/sys/class/net").join(&cfg.iface).exists() {
        rollback(runner, &cfg.iface);
    }

    let add = argv(&[
        "ip",
        "link",
        "add",
        "dev",
        &cfg.iface,
        "type",
        cfg.driver.module(),
    ]);
    match runner.run(&add) {
        Ok(out) if out.success() => {}
        Ok(out) => {
            let _ = fs::remove_file(&cfg_path);
            if out.stderr.contains("Unknown device type") {
                return Err(format!(
                    "kmod-{} недоступен: userspace-fallback запрещён",
                    cfg.driver.module()
                ));
            }
            return Err(format!("ip link add: {} {}", out.status, out.stderr.trim()));
        }
        Err(e) => {
            let _ = fs::remove_file(&cfg_path);
            return Err(format!("ip link add: {e}"));
        }
    }
    let path_str = cfg_path.to_string_lossy();
    let setconf = argv(&[cfg.driver.tool(), "setconf", &cfg.iface, &path_str]);
    match runner.run(&setconf) {
        Ok(out) if out.success() => match configure_link(runner, cfg) {
            Ok(()) => Ok(cfg_path),
            Err(e) => {
                rollback(runner, &cfg.iface);
                let _ = fs::remove_file(&cfg_path);
                Err(e)
            }
        },
        Ok(out) => {
            rollback(runner, &cfg.iface);
            let _ = fs::remove_file(&cfg_path);
            Err(format!("setconf: {} {}", out.status, out.stderr.trim()))
        }
        Err(e) => {
            rollback(runner, &cfg.iface);
            let _ = fs::remove_file(&cfg_path);
            Err(format!("setconf: {e}"))
        }
    }
}

/// `awg setconf` не принимает Address/DNS/MTU/Table — адреса и MTU задаём
/// отдельными командами `ip`. Порядок важен: сначала device, затем адреса,
/// затем поднятие интерфейса.
fn configure_link<R: CmdRunner>(runner: &R, cfg: &AwgConfig) -> Result<(), String> {
    let mtu = cfg.mtu.to_string();
    let commands = std::iter::once(argv(&["ip", "link", "set", "dev", &cfg.iface, "mtu", &mtu]))
        .chain(
            cfg.address
                .iter()
                // Cloudflare WARP выдаёт один и тот же 172.16.0.2/32 и для
                // MASQUE, и для AmneziaWG: без noprefixroute в main table
                // появляются два маршрута на один адрес. Маршруты туннелей
                // живут в таблицах 101/103, host-route в main не нужна.
                .map(|addr| {
                    argv(&[
                        "ip",
                        "addr",
                        "add",
                        addr,
                        "dev",
                        &cfg.iface,
                        "noprefixroute",
                    ])
                }),
        )
        .chain(std::iter::once(argv(&[
            "ip", "link", "set", "dev", &cfg.iface, "up",
        ])));
    for cmd in commands {
        match runner.run(&cmd) {
            Ok(out) if out.success() => {}
            Ok(out) => {
                return Err(format!(
                    "{}: {} {}",
                    cmd.join(" "),
                    out.status,
                    out.stderr.trim()
                ))
            }
            Err(e) => return Err(format!("{}: {e}", cmd.join(" "))),
        }
    }
    Ok(())
}

/// Снять интерфейс и удалить секретный конфиг.
pub fn down<R: CmdRunner>(runner: &R, iface: &str, dir: &Path) -> Result<bool, String> {
    let del = argv(&["ip", "link", "del", "dev", iface]);
    match runner.run(&del) {
        Ok(out) if out.success() => {}
        Ok(out)
            if out.stderr.contains("No such device")
                || out.stderr.contains("Cannot find device") =>
        {
            return Ok(false)
        }
        Ok(out) => return Err(format!("ip link del: {} {}", out.status, out.stderr.trim())),
        Err(e) => return Err(format!("ip link del: {e}")),
    }
    let _ = fs::remove_file(dir.join(format!("{iface}.conf")));
    Ok(true)
}

pub fn rollback<R: CmdRunner>(runner: &R, iface: &str) {
    let del = argv(&["ip", "link", "del", "dev", iface]);
    let _ = runner.run(&del);
}

pub fn status<R: CmdRunner>(runner: &R, iface: &str) -> Result<bool, String> {
    let show = argv(&["ip", "link", "show", "dev", iface]);
    match runner.run(&show) {
        Ok(out) if out.success() => Ok(true),
        Ok(out) if out.stderr.contains("No such device") => Ok(false),
        Ok(out) => Err(format!(
            "ip link show: {} {}",
            out.status,
            out.stderr.trim()
        )),
        Err(e) => Err(format!("ip link show: {e}")),
    }
}

#[cfg(test)]
#[path = "runner_tests.rs"]
mod runner_tests;
