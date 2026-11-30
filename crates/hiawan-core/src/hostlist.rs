//! Sans-I/O утилиты для списков доменов (Host List).
//!
//! Имена списков — `[a-z0-9_-]{1,32}`, файлы лежат только в
//! `/etc/hiawan/lists/<name>.txt`. Сетевые вызовов здесь нет: нормализация
//! GitHub-ссылок и разбор `.lst` — чистые функции.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Предел размера одного списка: ~20 000 доменов, защита RAM роутера.
pub const MAX_LIST_BYTES: usize = 512 * 1024;
/// Предел числа строк одного списка доменов ( domains.txt ).
pub const MAX_LIST_LINES: usize = 5000;
pub const LIST_DIR: &str = "/etc/hiawan/lists";
const GITHUB_BLOB: &str = "/blob/";

/// Имя списка: только безопасные символы, без `..`, `/` и абсолютных путей.
pub fn valid_list_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Полный путь файла списка (только после `valid_list_name`).
pub fn list_path(name: &str) -> String {
    let mut path = String::from(LIST_DIR);
    path.push('/');
    path.push_str(name);
    path.push_str(".txt");
    path
}

/// `github.com/<owner>/<repo>/blob/<branch>/<path>` → raw-ссылка на текст.
/// Уже-normalized raw URL и посторонние ссылки возвращаются как есть.
pub fn normalize_github_url(url: &str) -> String {
    let trimmed = url.trim();
    let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    else {
        return trimmed.to_string();
    };

    if let Some(after) = rest.strip_prefix("raw.githubusercontent.com/") {
        return format!("https://raw.githubusercontent.com/{after}");
    }
    if let Some(after) = rest.strip_prefix("github.com/") {
        if let Some(pos) = after.find(GITHUB_BLOB) {
            let head = &after[..pos];
            let tail = &after[pos + GITHUB_BLOB.len()..];
            return format!("https://raw.githubusercontent.com/{head}/{tail}");
        }
        return format!("https://github.com/{after}");
    }
    trimmed.to_string()
}

/// Один домен: без порта, пути, схемы и префиксов фильтров.
fn clean_candidate(line: &str) -> &str {
    let mut s = line.trim();
    if let Some(pos) = s.find('#') {
        s = s[..pos].trim();
    }
    for prefix in ["https://", "http://", "||", "domain:", "full:", "@@"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    if let Some(rest) = s.strip_suffix('^') {
        s = rest;
    }
    if let Some(pos) = s.find('/') {
        s = &s[..pos];
    }
    if let Some(pos) = s.rfind(':') {
        if pos + 1 < s.len() && s[pos + 1..].bytes().all(|b| b.is_ascii_digit()) {
            s = &s[..pos];
        }
    }
    s.trim()
}

fn looks_like_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    // IP-адреса в списки доменов не попадают.
    if s.parse::<core::net::IpAddr>().is_ok() {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// Извлечь чистые домены из `.lst` / URL-списка, сохранив порядок и убрав дубли.
pub fn normalize_domains(content: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in content.lines() {
        let candidate = clean_candidate(line).to_ascii_lowercase();
        if !looks_like_domain(&candidate) {
            continue;
        }
        if !out.iter().any(|existing| existing == &candidate) {
            out.push(candidate);
        }
    }
    out
}

/// Превышен лимит физических строк файла списка.
pub fn too_many_lines(content: &str) -> bool {
    content.lines().count() > MAX_LIST_LINES
}

/// Число активных доменов (комментарии и пустые строки не считаются).
pub fn domain_count(content: &str) -> usize {
    normalize_domains(content).len()
}

#[cfg(test)]
mod tests;
