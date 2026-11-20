//! Детерминированный, сериализуемый план применения. Одна ответственность:
//! представить намерение ядра в виде данных, пригодных для `--dry-run`,
//! `explain`, атомарного batch и отката. Реальный nfnetlink — итерация C.

use alloc::string::String;
use alloc::vec::Vec;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PlanAction {
    NftBatchBegin {
        generation: u32,
    },
    NftAddTable {
        name: String,
    },
    NftAddChain {
        table: String,
        name: String,
    },
    NftAddSet {
        table: String,
        name: String,
        kind: String,
    },
    NftAddRule {
        table: String,
        chain: String,
        expr: String,
    },
    NftBatchCommit {
        generation: u32,
    },
    NftBatchAbort {
        generation: u32,
    },
    RouteAdd {
        table: u32,
        dev: String,
        dst: String,
    },
    Dnat {
        from: String,
        to: String,
    },
    DnsUpstream {
        address: String,
        detour: Option<String>,
    },
    PluginStart {
        name: String,
    },
    PluginStop {
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct CompilePlan {
    pub generation: u32,
    pub actions: Vec<PlanAction>,
}

impl CompilePlan {
    pub fn new(generation: u32) -> Self {
        CompilePlan {
            generation,
            actions: Vec::new(),
        }
    }

    pub fn push(&mut self, action: PlanAction) {
        self.actions.push(action);
    }

    /// Стабильный FNV-1a по каноническому JSON. Используется для проверки
    /// идемпотентности `apply` и для `explain`.
    pub fn digest(&self) -> u64 {
        let json = self.to_json();
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in json.bytes() {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100_0000_01b3);
        }
        hash
    }

    pub fn to_json(&self) -> String {
        // `Serialize` для CompilePlan/PlanAction инфаллибилен: мёртвая ветка
        // обработки ошибки убрана, чтобы не создавать непокрываемую функцию.
        serde_json::to_string(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests;
