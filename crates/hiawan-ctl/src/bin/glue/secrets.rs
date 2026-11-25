//! Секреты для внешнего curl: `Authorization` и тело с лицензией живут в
//! файлах 0600 внутри каталога 0700 и удаляются по `Drop`. Не попадают в
//! `argv`, `ps` и логи. Модуль системной обвязки — не компилируется в тестах.

use hiawan_ctl::cli;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SECRET_SEQ: AtomicUsize = AtomicUsize::new(0);

pub struct SecretHeaders {
    dir: PathBuf,
    paths: Vec<PathBuf>,
}

impl SecretHeaders {
    pub fn new() -> Result<Self, String> {
        // Уникальный каталог 0700 создаётся сразу с нужным режимом: иначе
        // между `create_dir_all` и `chmod` секреты видны другим пользователям.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(".hiawan-curl-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("secret dir: {e}"))?;
        Ok(Self {
            dir,
            paths: Vec::new(),
        })
    }

    fn write(&mut self, content: &str) -> Result<String, String> {
        let n = SECRET_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = self.dir.join(format!("secret-{}-{n}", std::process::id()));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("secret file: {e}"))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("secret write: {e}"))?;
        let text = path.to_string_lossy().into_owned();
        self.paths.push(path);
        Ok(text)
    }

    /// Возвращает пару `(имя заголовка, путь к файлу)` для `-H @file`.
    pub fn bearer(&mut self, token: &str) -> Result<(String, String), String> {
        Ok((
            "Authorization".to_string(),
            self.write(&format!("Authorization: Bearer {token}"))?,
        ))
    }

    /// Возвращает путь к файлу тела для `-d @file`.
    pub fn body(&mut self, body: &str) -> Result<String, String> {
        self.write(body)
    }
}

impl Drop for SecretHeaders {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = fs::remove_file(path);
        }
        // Удаляем каталог только если он пуст (возможно, создан другим процессом).
        let _ = fs::remove_dir(&self.dir);
    }
}

/// HTTP-запрос → curl, у которого `Authorization` и тело с лицензией лежат
/// в файлах 0600: ни токен, ни лицензия не попадают в `argv`/`ps`.
pub fn secure_curl_request(
    req: &hiawan_ctl::warp::HttpRequest,
    endpoint_ip: Option<&str>,
    secrets: &mut SecretHeaders,
) -> Result<String, String> {
    let mut headers = req.headers.clone();
    let mut header_files = Vec::new();
    if let Some(pos) = headers
        .iter()
        .position(|(key, _)| key.eq_ignore_ascii_case("Authorization"))
    {
        let (_, value) = headers.remove(pos);
        let token = value.strip_prefix("Bearer ").unwrap_or(&value);
        header_files.push(secrets.bearer(token)?);
    }
    let body_file = if req.body.contains("\"license\"") {
        Some(secrets.body(&req.body)?)
    } else {
        None
    };
    Ok(cli::render_curl_command_secure(
        req.method,
        &req.url,
        &headers,
        &req.body,
        endpoint_ip,
        &header_files,
        body_file.as_deref(),
    ))
}
