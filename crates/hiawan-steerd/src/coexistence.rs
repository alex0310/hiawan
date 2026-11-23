//! Детекция конфликтов сосуществования с zapret/zapret2 (§совместимость).
//!
//! При старте и `apply` steerd проверяет наличие zapret/zapret2 и пересечение
//! `HIAWAN_BYPASS_BIT` с `desync_mark`/`desync_mark_postnat` из UCI. При конфликте
//! демон логирует предупреждение, выставляет метрику
//! `hiawan_coexistence_conflict` и переходит в fail-open режим: пакетам не
//! выдаётся drop/tunnel verdict, пока конфликт не снят.

use std::path::Path;
use std::process::Command;

pub const ZAPRET2_INIT: &str = "/etc/init.d/zapret2";
pub const ZAPRET_INIT: &str = "/etc/init.d/zapret";
pub const NFQWS_GLOB_DIR: &str = "/var/run";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoexistenceReport {
    pub zapret_detected: bool,
    pub zapret2_detected: bool,
    pub desync_mark: Option<u32>,
    pub desync_mark_postnat: Option<u32>,
    pub conflict: bool,
    pub reasons: Vec<String>,
}

impl CoexistenceReport {
    pub fn clear() -> Self {
        Self {
            zapret_detected: false,
            zapret2_detected: false,
            desync_mark: None,
            desync_mark_postnat: None,
            conflict: false,
            reasons: Vec::new(),
        }
    }
}

pub trait Probe {
    fn path_exists(&self, path: &str) -> bool;
    fn nft_tables(&self) -> Result<String, String>;
    fn uci_get(&self, key: &str) -> Result<String, String>;
    fn var_run_has_nfqws(&self) -> bool;
}

pub struct SystemProbe;

impl Probe for SystemProbe {
    fn path_exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn nft_tables(&self) -> Result<String, String> {
        let out = Command::new("nft")
            .args(["list", "tables"])
            .output()
            .map_err(|e| format!("nft list tables: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "nft list tables failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn uci_get(&self, key: &str) -> Result<String, String> {
        let out = Command::new("uci")
            .args(["-q", "get", key])
            .output()
            .map_err(|e| format!("uci get {key}: {e}"))?;
        if !out.status.success() {
            return Err(format!("uci get {key}: missing"));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn var_run_has_nfqws(&self) -> bool {
        let Ok(rd) = std::fs::read_dir(NFQWS_GLOB_DIR) else {
            return false;
        };
        rd.flatten().any(|e| {
            e.file_name()
                .to_str()
                .map(|n| n.starts_with("nfqws"))
                .unwrap_or(false)
        })
    }
}

pub fn parse_u32_mark(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

pub fn marks_conflict(hiawan_bypass: u32, desync: Option<u32>) -> bool {
    desync.map(|m| m & hiawan_bypass != 0).unwrap_or(false)
}

pub fn detect_with_probe<P: Probe>(probe: &P, hiawan_bypass: u32) -> CoexistenceReport {
    let mut r = CoexistenceReport::clear();
    let tables = probe.nft_tables().unwrap_or_default();
    let has_zapret2_table = tables.lines().any(|l| l.contains("table inet zapret2"));
    let has_zapret_table = tables.lines().any(|l| l.contains("table inet zapret"));
    let has_zapret2_init = probe.path_exists(ZAPRET2_INIT);
    let has_zapret_init = probe.path_exists(ZAPRET_INIT);
    let has_nfqws = probe.var_run_has_nfqws();

    r.zapret2_detected = has_zapret2_table || has_zapret2_init;
    r.zapret_detected = has_zapret_table || has_zapret_init || has_nfqws;

    if r.zapret2_detected {
        r.desync_mark = probe
            .uci_get("zapret2.main.desync_mark")
            .ok()
            .and_then(|v| parse_u32_mark(&v));
        r.desync_mark_postnat = probe
            .uci_get("zapret2.main.desync_mark_postnat")
            .ok()
            .and_then(|v| parse_u32_mark(&v));
        if marks_conflict(hiawan_bypass, r.desync_mark) {
            r.conflict = true;
            r.reasons.push(format!(
                "zapret2 desync_mark {:#x} пересекается с HIAWAN_BYPASS_BIT {:#x}",
                r.desync_mark.unwrap_or(0),
                hiawan_bypass
            ));
        }
        if marks_conflict(hiawan_bypass, r.desync_mark_postnat) {
            r.conflict = true;
            r.reasons.push(format!(
                "zapret2 desync_mark_postnat {:#x} пересекается с HIAWAN_BYPASS_BIT {:#x}",
                r.desync_mark_postnat.unwrap_or(0),
                hiawan_bypass
            ));
        }
        // Активный zapret2 с тем же NFQUEUE-экосистемой — предупреждаем даже без
        // пересечения битов, т.к. порядок хуков/очередей может ломать классификацию.
        if !r.conflict {
            r.reasons.push(
                "zapret2 обнаружен; пересечения bypass-бита нет, но требуется проверка nft/NFQUEUE"
                    .into(),
            );
        }
    } else if r.zapret_detected {
        // zapret v1: в разных сборках ключи UCI бывают в lower/UPPER case.
        let dm = ["zapret.config.desync_mark", "zapret.config.DESYNC_MARK"]
            .into_iter()
            .find_map(|k| probe.uci_get(k).ok().and_then(|v| parse_u32_mark(&v)));
        let dmp = [
            "zapret.config.desync_mark_postnat",
            "zapret.config.DESYNC_MARK_POSTNAT",
        ]
        .into_iter()
        .find_map(|k| probe.uci_get(k).ok().and_then(|v| parse_u32_mark(&v)));
        r.desync_mark = dm;
        r.desync_mark_postnat = dmp;
        if marks_conflict(hiawan_bypass, dm) {
            r.conflict = true;
            r.reasons.push(format!(
                "zapret desync_mark {:#x} пересекается с HIAWAN_BYPASS_BIT {:#x}",
                dm.unwrap_or(0),
                hiawan_bypass
            ));
        }
        if marks_conflict(hiawan_bypass, dmp) {
            r.conflict = true;
            r.reasons.push(format!(
                "zapret desync_mark_postnat {:#x} пересекается с HIAWAN_BYPASS_BIT {:#x}",
                dmp.unwrap_or(0),
                hiawan_bypass
            ));
        }
    }
    r
}

pub fn detect(hiawan_bypass: u32) -> CoexistenceReport {
    detect_with_probe(&SystemProbe, hiawan_bypass)
}

#[cfg(test)]
mod tests;
