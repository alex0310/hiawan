//! Рендеринг команд внешнего HTTP-клиента (curl) и разбор ответа.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;

/// Одинарные кавычки для `sh -c`: тело JSON и URL не должны интерпретироваться.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// command line для внешнего `curl` (HTTP/TLS делегируется агенту, §24).
/// `endpoint_ip` — обход DNS/блокировок: curl резолвит host из URL в IP,
/// сохраняя SNI/Host для TLS.
pub fn render_curl_command(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
) -> String {
    render_curl_command_with_endpoint(method, url, headers, body, None)
}

pub fn render_curl_command_with_endpoint(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    endpoint_ip: Option<&str>,
) -> String {
    let mut parts = vec!["curl".to_string(), "-sS".to_string()];
    if let Some(ip) = endpoint_ip {
        if let Some(host_port) = url_host_port(url) {
            parts.push("--resolve".to_string());
            parts.push(shell_quote(&format!("{host_port}:{ip}")));
        }
    }
    parts.extend([
        "-X".to_string(),
        method.to_string(),
        "-d".to_string(),
        shell_quote(body),
    ]);
    for (key, value) in headers {
        parts.push("-H".to_string());
        parts.push(shell_quote(&format!("{key}: {value}")));
    }
    parts.push(shell_quote(url));
    parts.push("-w".to_string());
    parts.push(shell_quote("\n__HIAWAN_HTTP_STATUS:%{http_code}__"));
    parts.join(" ")
}

/// Версия рендера без секретов в `argv`: чувствительные заголовки и тело
/// передаются через файлы (`curl -H @file`, `curl -d @file`), которые создаёт
/// вызывающая сторона с режимом 0600 и удаляет после запроса.
pub fn render_curl_command_secure(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
    endpoint_ip: Option<&str>,
    header_files: &[(String, String)],
    body_file: Option<&str>,
) -> String {
    let mut parts = vec!["curl".to_string(), "-sS".to_string()];
    if let Some(ip) = endpoint_ip {
        if let Some(host_port) = url_host_port(url) {
            parts.push("--resolve".to_string());
            parts.push(shell_quote(&format!("{host_port}:{ip}")));
        }
    }
    parts.extend(["-X".to_string(), method.to_string()]);
    match body_file {
        Some(path) => {
            parts.push("-d".to_string());
            parts.push(shell_quote(&format!("@{path}")));
        }
        None => {
            parts.push("-d".to_string());
            parts.push(shell_quote(body));
        }
    }
    for (key, value) in headers {
        if header_files
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(key))
        {
            continue;
        }
        parts.push("-H".to_string());
        parts.push(shell_quote(&format!("{key}: {value}")));
    }
    for (_, path) in header_files {
        parts.push("-H".to_string());
        parts.push(shell_quote(&format!("@{path}")));
    }
    parts.push(shell_quote(url));
    parts.push("-w".to_string());
    parts.push(shell_quote("\n__HIAWAN_HTTP_STATUS:%{http_code}__"));
    parts.join(" ")
}

/// Разбирает stdout curl с маркером `__HIAWAN_HTTP_STATUS:<code>__`.
pub fn parse_curl_http_output(stdout: &str) -> (&str, Option<u16>) {
    let marker = "__HIAWAN_HTTP_STATUS:";
    if let Some(pos) = stdout.rfind(marker) {
        let (body, rest) = stdout.split_at(pos);
        let status = rest
            .trim_end()
            .strip_prefix(marker)
            .and_then(|s| s.strip_suffix("__"))
            .and_then(|s| s.trim().parse::<u16>().ok());
        (body.trim_end_matches('\n'), status)
    } else {
        (stdout, None)
    }
}

fn url_host_port(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split('/').next()?.split('?').next()?;
    if host.is_empty() {
        return None;
    }
    let port = if url.starts_with("https://") { 443 } else { 80 };
    if host
        .rsplit(':')
        .next()
        .is_some_and(|p| p.parse::<u16>().is_ok())
        && host.contains(':')
        && !host.starts_with('[')
    {
        // host:port уже задан
        Some(host.to_string())
    } else {
        Some(format!("{host}:{port}"))
    }
}
