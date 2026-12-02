//! Управление Zapret2 из LuCI: только два фиксированных действия, без
//! пользовательских аргументов (защита от произвольных команд).

use super::*;
use hiawan_steerd::control_ext::ExtendedRequest;
use std::process::Command;
use std::thread;

const INSTALL_LOG: &str = "/tmp/hiawan-zapret2-install.log";
const INSTALL_CMD: &str = "wget -qO- https://raw.githubusercontent.com/alex0310/zapret2-openwrt/main/install-zapret2.sh | sh -s -- --yes --no-lang-ru --allow-unsupported --start";
const REMOVE_CMD: &str =
    "/etc/init.d/zapret2 stop; /etc/init.d/zapret2 disable; apk del zapret2 luci-app-zapret2";

fn run(cmd: &str) -> String {
    match Command::new("sh").args(["-c", cmd]).output() {
        Ok(out) => {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            if out.status.success() {
                format!("ok: {text}")
            } else {
                format!("failed ({}): {text}", out.status)
            }
        }
        Err(e) => format!("spawn failed: {e}"),
    }
}

/// Обработчик двух RPC-методов. Install идёт в фоне, чтобы не блокировать ctl.
pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>, now: u64) -> String {
    match req {
        ExtendedRequest::Zapret2Install => {
            event(ctx.ring, now, "zapret2: install started");
            thread::spawn(|| {
                let result = run(INSTALL_CMD);
                let _ = std::fs::write(INSTALL_LOG, result);
            });
            control_ext::render_operation_response(
                true,
                "installation started; see /tmp/hiawan-zapret2-install.log",
            )
        }
        ExtendedRequest::Zapret2Remove => {
            let result = run(REMOVE_CMD);
            let ok = result.starts_with("ok:");
            control_ext::render_operation_response(ok, &result)
        }
        _ => control_ext::render_operation_response(false, "unsupported zapret2 operation"),
    }
}
