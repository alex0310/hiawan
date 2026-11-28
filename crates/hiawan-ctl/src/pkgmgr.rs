//! Абстракция пакетного менеджера OpenWrt (§22 ТЗ).
//! 25.12 = `apk`, 24.10 = `opkg`. Прямых вызовов `opkg` в коде нет:
//! все команды формируются через `PkgManager` в единой точке.

use alloc::format;
use alloc::string::String;
#[cfg(any(test, feature = "std-io"))]
use std::path::Path;

pub const APK_BINARY: &str = "/usr/bin/apk";
pub const OPKG_BINARY: &str = "/bin/opkg";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkgManager {
    Apk,
    Opkg,
}

impl PkgManager {
    /// Чистое автоопределение: приоритет у `apk` (25.12+).
    pub fn detect_from_paths(apk_present: bool, opkg_present: bool) -> Option<PkgManager> {
        if apk_present {
            Some(PkgManager::Apk)
        } else if opkg_present {
            Some(PkgManager::Opkg)
        } else {
            None
        }
    }

    #[cfg(any(test, feature = "std-io"))]
    pub fn detect_runtime() -> Option<PkgManager> {
        PkgManager::detect_from_paths(
            Path::new(APK_BINARY).exists(),
            Path::new(OPKG_BINARY).exists(),
        )
    }

    pub fn binary(&self) -> &'static str {
        match self {
            PkgManager::Apk => "apk",
            PkgManager::Opkg => "opkg",
        }
    }

    pub fn as_str(&self) -> &'static str {
        self.binary()
    }

    /// Унифицированная проверка установленной зависимости.
    pub fn check_installed_cmd(&self, pkg: &str) -> String {
        match self {
            PkgManager::Apk => format!("apk info -e {}", pkg),
            PkgManager::Opkg => format!("opkg list-installed | grep -q \"^{} \"", pkg),
        }
    }

    pub fn install_cmd(&self, pkg: &str) -> String {
        match self {
            PkgManager::Apk => format!("apk add --allow-untrusted {}", pkg),
            PkgManager::Opkg => format!("opkg install {}", pkg),
        }
    }

    /// Команда установки локального пакета (используется `install.sh`).
    pub fn install_local_cmd(&self, path: &str) -> String {
        match self {
            PkgManager::Apk => format!("apk add --allow-untrusted {}", path),
            PkgManager::Opkg => format!("opkg install {}", path),
        }
    }

    pub fn package_extension(&self) -> &'static str {
        match self {
            PkgManager::Apk => "apk",
            PkgManager::Opkg => "ipk",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_prefers_apk() {
        assert_eq!(
            PkgManager::detect_from_paths(true, true),
            Some(PkgManager::Apk)
        );
        assert_eq!(
            PkgManager::detect_from_paths(true, false),
            Some(PkgManager::Apk)
        );
        assert_eq!(
            PkgManager::detect_from_paths(false, true),
            Some(PkgManager::Opkg)
        );
        assert_eq!(PkgManager::detect_from_paths(false, false), None);
    }

    #[test]
    fn binary_and_extension() {
        assert_eq!(PkgManager::Apk.binary(), "apk");
        assert_eq!(PkgManager::Opkg.as_str(), "opkg");
        assert_eq!(PkgManager::Apk.package_extension(), "apk");
        assert_eq!(PkgManager::Opkg.package_extension(), "ipk");
        assert_eq!(APK_BINARY, "/usr/bin/apk");
        assert_eq!(OPKG_BINARY, "/bin/opkg");
    }

    #[test]
    fn check_installed_commands() {
        assert_eq!(
            PkgManager::Apk.check_installed_cmd("kmod-nft-queue"),
            "apk info -e kmod-nft-queue"
        );
        assert_eq!(
            PkgManager::Opkg.check_installed_cmd("kmod-nft-queue"),
            "opkg list-installed | grep -q \"^kmod-nft-queue \""
        );
    }

    #[test]
    fn install_commands_never_call_opkg_directly() {
        assert!(PkgManager::Apk
            .install_cmd("ip-full")
            .starts_with("apk add"));
        assert!(PkgManager::Opkg
            .install_cmd("ip-full")
            .starts_with("opkg install"));
        assert_eq!(
            PkgManager::Apk.install_local_cmd("/tmp/hiawan.apk"),
            "apk add --allow-untrusted /tmp/hiawan.apk"
        );
        assert_eq!(
            PkgManager::Opkg.install_local_cmd("/tmp/hiawan.ipk"),
            "opkg install /tmp/hiawan.ipk"
        );
    }

    #[test]
    fn runtime_detection_does_not_panic() {
        // На хосте может не быть ни apk, ни opkg — результат просто Option.
        let _ = PkgManager::detect_runtime();
    }
}
