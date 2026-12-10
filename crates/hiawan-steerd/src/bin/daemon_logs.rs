//! Сохранение/очистка кольцевого журнала из LuCI. Путь и имя файла задаёт
//! демон: клиент не может передать произвольный путь. Файл создаётся 0600.

use super::*;
use hiawan_core::logbuf::LogLevel;
use hiawan_steerd::control_ext::ExtendedRequest;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

const LOG_DIR: &str = "/etc/hiawan/logs";

fn frame(result: &str) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{result}}}")
}

pub(crate) fn handle(req: ExtendedRequest, ctx: &mut ExtContext<'_>) -> String {
    match req {
        ExtendedRequest::LogsSave => {
            let result = (|| -> Result<String, String> {
                let text = ctx.ring.render_text(LogLevel::Debug);
                fs::create_dir_all(LOG_DIR).map_err(|e| format!("каталог логов: {e}"))?;
                let secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|e| format!("время: {e}"))?
                    .as_secs();
                let path = format!("{LOG_DIR}/hiawan-{secs}.log");
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(|e| format!("файл лога: {e}"))?;
                file.write_all(text.as_bytes())
                    .map_err(|e| format!("запись лога: {e}"))?;
                file.sync_all().map_err(|e| format!("fsync: {e}"))?;
                Ok(serde_json::json!({
                    "ok": true,
                    "path": path,
                    "bytes": text.len(),
                })
                .to_string())
            })();
            match result {
                Ok(v) => frame(&v),
                Err(e) => control_ext::render_operation_response(false, &e),
            }
        }
        ExtendedRequest::LogsClear => {
            ctx.ring.clear();
            frame("{\"ok\":true}")
        }
        _ => control_ext::render_operation_response(false, "unsupported logs request"),
    }
}
