//! Разбор `/etc/openwrt_release` и выбор формата пакета (§22 ТЗ).
//! `DISTRIB_RELEASE` и `DISTRIB_ARCH` читаются как пары `KEY='value'`.

use alloc::format;
use alloc::string::{String, ToString};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub release: String,
    pub arch: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseError {
    MissingRelease,
    MissingArch,
    BadRelease,
}

impl core::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReleaseError::MissingRelease => write!(f, "нет DISTRIB_RELEASE"),
            ReleaseError::MissingArch => write!(f, "нет DISTRIB_ARCH"),
            ReleaseError::BadRelease => write!(f, "некорректный DISTRIB_RELEASE"),
        }
    }
}

fn unquote(value: &str) -> String {
    let v = value.trim();
    let v = v.strip_prefix('\'').unwrap_or(v);
    let v = v.strip_suffix('\'').unwrap_or(v);
    v.strip_prefix('"')
        .unwrap_or(v)
        .trim_end_matches('"')
        .to_string()
}

pub fn parse_openwrt_release(text: &str) -> Result<ReleaseInfo, ReleaseError> {
    let mut release = None;
    let mut arch = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "DISTRIB_RELEASE" => release = Some(unquote(v)),
                "DISTRIB_ARCH" => arch = Some(unquote(v)),
                _ => {}
            }
        }
    }
    let release = release.ok_or(ReleaseError::MissingRelease)?;
    let arch = arch.ok_or(ReleaseError::MissingArch)?;
    if parse_release_version(&release).is_none() {
        return Err(ReleaseError::BadRelease);
    }
    Ok(ReleaseInfo { release, arch })
}

/// `(major, minor)` из `25.12.0`, `24.10.2`, `SNAPSHOT`.
pub fn parse_release_version(release: &str) -> Option<(u32, u32)> {
    let core = release.split(['-', '+']).next().unwrap_or(release);
    let mut it = core.split('.');
    let major = it.next()?.parse::<u32>().ok()?;
    let minor = it.next().unwrap_or("0").parse::<u32>().ok()?;
    Some((major, minor))
}

/// 25.12 и новее → `apk`; 24.10 и старше → `ipk`.
pub fn is_apk_release(release: &str) -> bool {
    match parse_release_version(release) {
        Some((major, minor)) => (major, minor) >= (25, 12),
        None => false,
    }
}

impl ReleaseInfo {
    pub fn is_apk(&self) -> bool {
        is_apk_release(&self.release)
    }
    pub fn package_extension(&self) -> &'static str {
        if self.is_apk() {
            "apk"
        } else {
            "ipk"
        }
    }
    pub fn package_name(&self, name: &str, version: &str) -> String {
        format!(
            "{}_{}_{}.{}",
            name,
            version,
            self.arch,
            self.package_extension()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R25: &str =
        "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='25.12.0'\nDISTRIB_ARCH='aarch64_cortex-a53'\n";
    const R24: &str =
        "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='24.10.2'\nDISTRIB_ARCH='mipsel_24kc'\n";

    #[test]
    fn parse_both_releases() {
        let a = parse_openwrt_release(R25).unwrap();
        assert_eq!(a.release, "25.12.0");
        assert_eq!(a.arch, "aarch64_cortex-a53");
        let b = parse_openwrt_release(R24).unwrap();
        assert_eq!(b.arch, "mipsel_24kc");
    }

    #[test]
    fn apk_vs_ipk() {
        assert!(is_apk_release("25.12.0"));
        assert!(is_apk_release("26.1.0"));
        assert!(!is_apk_release("24.10.2"));
        assert!(!is_apk_release("23.05.5"));
        assert!(!is_apk_release("SNAPSHOT"));
        assert_eq!(
            parse_openwrt_release(R25).unwrap().package_extension(),
            "apk"
        );
        assert_eq!(
            parse_openwrt_release(R24).unwrap().package_extension(),
            "ipk"
        );
        assert_eq!(
            parse_openwrt_release(R25)
                .unwrap()
                .package_name("hiawan-steerd", "0.1.0"),
            "hiawan-steerd_0.1.0_aarch64_cortex-a53.apk"
        );
    }

    #[test]
    fn version_parsing() {
        assert_eq!(parse_release_version("25.12.0"), Some((25, 12)));
        assert_eq!(parse_release_version("24.10"), Some((24, 10)));
        assert_eq!(parse_release_version("25.12.0-rc1"), Some((25, 12)));
        assert_eq!(parse_release_version("SNAPSHOT"), None);
    }

    #[test]
    fn missing_fields_are_errors() {
        assert_eq!(
            parse_openwrt_release("DISTRIB_ARCH='x'"),
            Err(ReleaseError::MissingRelease)
        );
        assert_eq!(
            parse_openwrt_release("DISTRIB_RELEASE='25.12'"),
            Err(ReleaseError::MissingArch)
        );
        assert_eq!(
            parse_openwrt_release("DISTRIB_RELEASE='BAD'\nDISTRIB_ARCH='x'"),
            Err(ReleaseError::BadRelease)
        );
        assert!(!ReleaseError::MissingArch.to_string().is_empty());
        assert!(!ReleaseError::MissingRelease.to_string().is_empty());
        assert!(!ReleaseError::BadRelease.to_string().is_empty());
    }

    #[test]
    fn unquote_handles_quotes_and_empty() {
        assert_eq!(unquote("'x'"), "x");
        assert_eq!(unquote("\"y\""), "y");
        assert_eq!(unquote(" z "), "z");
    }
}
