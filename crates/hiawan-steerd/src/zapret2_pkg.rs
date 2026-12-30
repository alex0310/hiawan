//! Определение пакетного менеджера и разбор его базы для Zapret2.
//! OpenWrt 25.12 использует apk, 24.10 — opkg.

use std::path::Path;

pub const ZAPRET2_DEPS: &[&str] = &[
    "curl",
    "gzip",
    "libnetfilter-queue1",
    "libnfnetlink0",
    "luajit",
    "ncat",
    "unzip",
];

fn path_exists(path: &str) -> bool {
    Path::new(path).exists()
}

pub fn detect_opkg(apk_arch_exists: bool, opkg_bin_exists: bool) -> bool {
    !apk_arch_exists && opkg_bin_exists
}

pub fn uses_opkg() -> bool {
    detect_opkg(
        path_exists("/etc/apk/arch"),
        path_exists("/bin/opkg") || path_exists("/usr/bin/opkg"),
    )
}

/// Версия zapret2 из вывода `apk list --installed` / `apk info`.
pub fn parse_apk_list_version(output: &str) -> Option<String> {
    for line in output.lines() {
        let name = line.split_whitespace().next().unwrap_or("");
        let Some(rest) = name.strip_prefix("zapret2-") else {
            continue;
        };
        if rest.is_empty() || !rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        return Some(rest.to_string());
    }
    None
}

pub fn parse_apk_version(db: &str, pkg: &str) -> Option<String> {
    for block in db.split("\n\n") {
        let mut name = None;
        let mut ver = None;
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("P:") {
                name = Some(v);
            } else if let Some(v) = line.strip_prefix("V:") {
                ver = Some(v);
            }
        }
        if name == Some(pkg) {
            return Some(ver.unwrap_or("unknown").to_string());
        }
    }
    None
}

pub fn parse_opkg_version(db: &str, pkg: &str) -> Option<String> {
    for block in db.split("\n\n") {
        let mut name = None;
        let mut ver = None;
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("Package: ") {
                name = Some(v.trim());
            } else if let Some(v) = line.strip_prefix("Version: ") {
                ver = Some(v.trim());
            }
        }
        if name == Some(pkg) {
            return Some(ver.unwrap_or("unknown").to_string());
        }
    }
    None
}

pub fn parse_apk_packages(db: &str) -> Vec<String> {
    db.lines()
        .filter_map(|line| line.strip_prefix("P:"))
        .map(str::to_owned)
        .collect()
}

pub fn parse_opkg_packages(db: &str) -> Vec<String> {
    db.lines()
        .filter_map(|line| line.strip_prefix("Package: "))
        .map(|s| s.trim().to_string())
        .collect()
}

/// Строка `opkg list-installed`: `zapret2 - 1.0.9-r1`.
pub fn parse_opkg_list_version(output: &str, pkg: &str) -> Option<String> {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some(pkg) {
            let _ = parts.next();
            if let Some(ver) = parts.next() {
                return Some(ver.to_string());
            }
        }
    }
    None
}

pub fn installed_fast(opkg: bool) -> Option<String> {
    if opkg {
        for path in ["/usr/lib/opkg/status", "/var/lib/opkg/status"] {
            if let Ok(db) = std::fs::read_to_string(path) {
                if let Some(ver) = parse_opkg_version(&db, "zapret2") {
                    return Some(ver);
                }
            }
        }
        None
    } else {
        std::fs::read_to_string("/lib/apk/db/installed")
            .ok()
            .and_then(|db| parse_apk_version(&db, "zapret2"))
    }
}

pub fn installed_package_names(opkg: bool) -> Vec<String> {
    if opkg {
        for path in ["/usr/lib/opkg/status", "/var/lib/opkg/status"] {
            if let Ok(db) = std::fs::read_to_string(path) {
                return parse_opkg_packages(&db);
            }
        }
        Vec::new()
    } else {
        std::fs::read_to_string("/lib/apk/db/installed")
            .map(|db| parse_apk_packages(&db))
            .unwrap_or_default()
    }
}

pub fn missing_zapret2_deps(installed: &[String]) -> Vec<&'static str> {
    ZAPRET2_DEPS
        .iter()
        .copied()
        .filter(|name| {
            !installed.iter().any(|have| {
                have == name || (*name == "luajit" && matches!(have.as_str(), "luajit" | "luajit2"))
            })
        })
        .collect()
}

/// Ставит зависимости по одной, чтобы не уйти в OOM одной большой транзакцией.
pub fn deps_command(missing: &[&str], opkg: bool) -> String {
    let (update, add) = if opkg {
        ("opkg update", "opkg install")
    } else {
        ("apk update", "apk add")
    };
    let mut cmd =
        format!("sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; {update} || exit 1");
    for pkg in missing {
        cmd.push_str(&format!(
            "; sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; {add} {pkg} || exit 1"
        ));
    }
    cmd
}

pub fn remove_command(opkg: bool) -> String {
    let remove = if opkg {
        "opkg remove luci-app-zapret2; opkg remove zapret2"
    } else {
        "apk del zapret2 luci-app-zapret2"
    };
    format!("/etc/init.d/zapret2 stop; /etc/init.d/zapret2 disable; {remove}")
}

pub fn curl_install_command(opkg: bool) -> &'static str {
    if opkg {
        "opkg update && opkg install curl"
    } else {
        "apk add --no-cache curl"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_package_manager() {
        assert!(detect_opkg(false, true));
        assert!(!detect_opkg(true, true));
        assert!(!detect_opkg(false, false));
        let _ = uses_opkg();
    }

    #[test]
    fn parses_apk_and_opkg_versions() {
        assert_eq!(
            parse_apk_list_version("zapret2-1.0.1-r1\nluci-app-zapret2-1.0.1-r1"),
            Some("1.0.1-r1".into())
        );
        assert_eq!(parse_apk_list_version("busybox-1.36"), None);
        assert_eq!(parse_apk_list_version("zapret2-bad"), None);
        let apk_db = "P:busybox\nV:1.37\n\nP:zapret2\nV:1.0.9-r1\n";
        assert_eq!(
            parse_apk_version(apk_db, "zapret2"),
            Some("1.0.9-r1".into())
        );
        assert_eq!(
            parse_apk_version("P:zapret2\n", "zapret2"),
            Some("unknown".into())
        );
        assert_eq!(parse_apk_version(apk_db, "absent"), None);
        let opkg_db = "Package: busybox\nVersion: 1.36\n\nPackage: zapret2\nVersion: 1.0.9-r1\n";
        assert_eq!(
            parse_opkg_version(opkg_db, "zapret2"),
            Some("1.0.9-r1".into())
        );
        assert_eq!(
            parse_opkg_version("Package: zapret2\n", "zapret2"),
            Some("unknown".into())
        );
        assert_eq!(parse_opkg_version(opkg_db, "absent"), None);
        assert_eq!(
            parse_opkg_list_version("zapret2 - 1.0.9-r1\n", "zapret2"),
            Some("1.0.9-r1".into())
        );
        assert_eq!(parse_opkg_list_version("busybox - 1.36\n", "zapret2"), None);
    }

    #[test]
    fn reads_package_names_and_missing_deps() {
        assert_eq!(
            parse_apk_packages("P:busybox\nV:1\n\nP:curl\n"),
            vec!["busybox".to_string(), "curl".to_string()]
        );
        assert_eq!(
            parse_opkg_packages("Package: busybox\nVersion: 1\n\nPackage: curl\n"),
            vec!["busybox".to_string(), "curl".to_string()]
        );
        let _ = installed_fast(false);
        let _ = installed_fast(true);
        let _ = installed_package_names(false);
        let _ = installed_package_names(true);
        let have = vec!["busybox".to_string(), "curl".to_string()];
        let missing = missing_zapret2_deps(&have);
        assert!(!missing.contains(&"curl"));
        assert!(missing.contains(&"unzip"));
        let with_luajit2 = missing_zapret2_deps(&["luajit2".to_string()]);
        assert!(!with_luajit2.contains(&"luajit"));
        assert_eq!(missing_zapret2_deps(&[]).len(), ZAPRET2_DEPS.len());
    }

    #[test]
    fn builds_commands_for_both_package_managers() {
        let apk = deps_command(&["curl", "unzip"], false);
        assert!(apk.contains("apk update"));
        assert!(apk.contains("apk add curl"));
        assert!(apk.contains("apk add unzip"));
        assert!(!deps_command(&[], false).contains("apk add "));
        let opkg = deps_command(&["curl"], true);
        assert!(opkg.contains("opkg update"));
        assert!(opkg.contains("opkg install curl"));
        assert!(remove_command(false).contains("apk del zapret2 luci-app-zapret2"));
        assert!(remove_command(true).contains("opkg remove luci-app-zapret2"));
        assert!(remove_command(true).contains("opkg remove zapret2"));
        assert!(curl_install_command(false).contains("apk add"));
        assert!(curl_install_command(true).contains("opkg install curl"));
    }
}
