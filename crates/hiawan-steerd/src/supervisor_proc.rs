//! Низкоуровневые операции с процессами плагинов: spawn/kill/wait helpers.
//! Отдельный модуль для соблюдения лимита размера файлов и изоляции unsafe.

use crate::plugin_isolation;
use crate::plugin_isolation::IsolationConfig;
use crate::plugins::{
    plugin_env, plugin_exec_path, plugin_ready_path, plugin_work_dir, RLIMIT_AS_BYTES,
};
use crate::supervisor::SupervisorConfig;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

/// Формат кода завершения для логов.
pub fn exit_code(status: i32) -> String {
    if libc::WIFEXITED(status) {
        format!("exit {}", libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        format!("signal {}", libc::WTERMSIG(status))
    } else {
        format!("status {status}")
    }
}

/// Отправить сигнал группе процессов (pid используется как pgid после setsid).
pub fn kill_process_group(pid: i32, sig: i32) -> io::Result<()> {
    let rc = unsafe { libc::kill(-pid, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// SIGKILL группе процессов и дождаться (reap) прямого ребёнка, чтобы
/// неудачный запуск плагина не оставлял зомби в таблице процессов.
pub fn kill_and_reap(pid: i32) {
    let _ = kill_process_group(pid, libc::SIGKILL);
    let mut status = 0i32;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status as *mut i32, 0) };
        if rc == pid {
            break;
        }
        if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
}

/// Преобразование C-строки с фиксированным сообщением об ошибке.
fn cstring_arg(bytes: &[u8], what: &'static str) -> io::Result<CString> {
    match CString::new(bytes) {
        Ok(v) => Ok(v),
        Err(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, what)),
    }
}

/// C-строка для пары переменных окружения; пары с NUL отбрасываются.
fn env_cstring(pair: &(String, String)) -> Option<CString> {
    CString::new(format!("{}={}", pair.0, pair.1)).ok()
}

fn c_char_ptr(s: &CString) -> *const libc::c_char {
    s.as_ptr()
}

/// Изоляция ребёнка до `execve`: `no_new_privs` обязателен всегда, seccomp и
/// сброс uid/gid — только при `plugin_isolation=1` (по умолчанию выключено).
pub fn harden_child(name: &str, isolation: &IsolationConfig) -> io::Result<()> {
    isolation
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Запрет ptrace теми же uid (кроме CAP_SYS_PTRACE) и защита от сирот.
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
    }
    if let Some((uid, gid)) = isolation.drop_for(name) {
        plugin_isolation::drop_credentials(uid, gid)?;
    }
    if isolation.enabled {
        if let Err(e) = plugin_isolation::install_seccomp() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                e.to_string(),
            ));
        }
    }
    Ok(())
}

/// Дождаться маркера готовности плагина. Возвращает true, если плагин
/// успел проинициализировать UDS/config за отведённое время.
pub fn wait_ready(name: &str, timeout_ms: u64) -> bool {
    let path = plugin_ready_path(name);
    let started = Instant::now();
    loop {
        if path.exists() {
            return true;
        }
        if started.elapsed().as_millis() >= timeout_ms as u128 {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Запуск плагина: fork + setsid + setrlimit(RLIMIT_AS) + chdir + execve.
/// Возвращает PID ребёнка.
pub fn spawn_plugin(name: &str, cfg: &SupervisorConfig) -> io::Result<i32> {
    let exec = plugin_exec_path(name);
    let workdir = plugin_work_dir(name);
    fs::create_dir_all(&workdir)?;
    let _ = fs::set_permissions(&workdir, fs::Permissions::from_mode(0o750));

    let c_exec = cstring_arg(exec.to_string_lossy().as_bytes(), "bad exec path")?;
    let c_work = cstring_arg(workdir.to_string_lossy().as_bytes(), "bad workdir")?;
    let env_pairs = plugin_env(name, &cfg.ctl_socket, &cfg.dns_socket);
    let c_env: Vec<CString> = env_pairs.iter().filter_map(env_cstring).collect();
    let mut env_ptrs: Vec<*const libc::c_char> = c_env.iter().map(c_char_ptr).collect();
    env_ptrs.push(std::ptr::null());
    let arg0 = c_exec.clone();
    let mut argv: Vec<*const libc::c_char> = vec![arg0.as_ptr(), std::ptr::null()];

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        unsafe {
            // Новый сеанс/группа для группового SIGTERM/SIGKILL.
            let _ = libc::setsid();
            let lim = libc::rlimit {
                rlim_cur: RLIMIT_AS_BYTES as libc::rlim_t,
                rlim_max: RLIMIT_AS_BYTES as libc::rlim_t,
            };
            let _ = libc::setrlimit(libc::RLIMIT_AS, &lim);
            if harden_child(name, &cfg.isolation).is_err() {
                libc::_exit(127);
            }
            let _ = libc::chdir(c_work.as_ptr());
            libc::execve(c_exec.as_ptr(), argv.as_mut_ptr(), env_ptrs.as_mut_ptr());
            libc::_exit(127);
        }
    }
    Ok(pid)
}

/// Дождаться завершения короткоживущего плагина. `Ok` только при чистом
/// `exit 0`; при истечении таймаута процесс убивается и одновременно репится.
pub fn wait_one_shot(pid: i32, timeout_ms: u64) -> Result<String, String> {
    let started = Instant::now();
    loop {
        let mut status = 0i32;
        let rc = unsafe { libc::waitpid(pid, &mut status as *mut i32, libc::WNOHANG) };
        if rc == pid {
            return if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                Ok(exit_code(status))
            } else {
                Err(exit_code(status))
            };
        }
        if rc < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        if started.elapsed().as_millis() >= timeout_ms as u128 {
            let _ = kill_process_group(pid, libc::SIGKILL);
            let mut status = 0i32;
            let _ = unsafe { libc::waitpid(pid, &mut status as *mut i32, 0) };
            return Err(format!("таймаут {timeout_ms} мс"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests;
