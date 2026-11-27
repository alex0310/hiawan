//! Компиляция валидной спеки в детерминированный план. Одна ответственность:
//! проверка графа ссылок/циклов и формирование `CompilePlan`.

use crate::model::{OutputKind, Spec};
use crate::plan::{CompilePlan, PlanAction};
use crate::spec::referenced_outputs;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    Cycle(Vec<String>),
    DuplicateInterface(String),
    MissingPlugin(String),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileError::Cycle(path) => write!(f, "цикл в выходах: {}", path.join(" -> ")),
            CompileError::DuplicateInterface(name) => {
                write!(f, "конфликт интерфейса '{}'", name)
            }
            CompileError::MissingPlugin(name) => {
                write!(f, "плагин '{}' отсутствует в plugins.allow", name)
            }
        }
    }
}

/// DFS по графу `members`/`over`. Возвращает путь цикла или `None`.
pub fn detect_cycle(spec: &Spec) -> Option<Vec<String>> {
    fn visit(
        name: &str,
        spec: &Spec,
        state: &mut BTreeSet<String>,
        done: &mut BTreeSet<String>,
        path: &mut Vec<String>,
    ) -> Option<Vec<String>> {
        if state.contains(name) {
            let start = path.iter().position(|p| p == name).unwrap_or(0);
            let mut cycle = path[start..].to_vec();
            cycle.push(name.to_string());
            return Some(cycle);
        }
        if done.contains(name) {
            return None;
        }
        state.insert(name.to_string());
        path.push(name.to_string());
        if let Some(output) = spec.outputs.get(name) {
            for next in referenced_outputs(output) {
                if let Some(c) = visit(next, spec, state, done, path) {
                    return Some(c);
                }
            }
        }
        path.pop();
        state.remove(name);
        done.insert(name.to_string());
        None
    }

    let mut done = BTreeSet::new();
    for name in spec.outputs.keys() {
        let mut state = BTreeSet::new();
        let mut path = Vec::new();
        if let Some(c) = visit(name, spec, &mut state, &mut done, &mut path) {
            return Some(c);
        }
    }
    None
}

/// Стабильный номер транзакции: одинаковая спека даёт одинаковый `generation`.
pub fn generation_for(spec: &Spec) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for (name, output) in &spec.outputs {
        // Любое изменение(output) — включая AWG-ключи — меняет generation.
        // Хэш не логируется и не содержит секрет в открытом виде.
        let text = format!("{name}:{output:?}");
        for b in text.bytes() {
            hash ^= b as u32;
            hash = hash.wrapping_mul(0x0100_0193);
        }
    }
    hash & 0x7fff_ffff
}

pub fn required_plugins(spec: &Spec) -> Vec<String> {
    let mut set = BTreeSet::new();
    for output in spec.outputs.values() {
        if output.kind == OutputKind::Plugin {
            if let Some(p) = &output.plugin {
                set.insert(p.clone());
            }
        }
    }
    set.into_iter().collect()
}

/// Плагины, занимающие резидентный слот. `awg` — короткоживущий конфигуратор:
/// он получает `config.json`, но не входит в `PluginStart` и не получает backoff.
pub fn resident_plugins(spec: &Spec) -> Vec<String> {
    required_plugins(spec)
        .into_iter()
        .filter(|p| p != "awg")
        .collect()
}

pub fn compile(spec: &Spec) -> Result<CompilePlan, CompileError> {
    if let Some(cycle) = detect_cycle(spec) {
        return Err(CompileError::Cycle(cycle));
    }
    let plugins = required_plugins(spec);
    if let Some(allowed) = &spec.plugins {
        for p in &plugins {
            if !allowed.allow.iter().any(|a| a == p) {
                return Err(CompileError::MissingPlugin(p.clone()));
            }
        }
    }

    let generation = generation_for(spec);
    let mut plan = CompilePlan::new(generation);
    plan.push(PlanAction::NftBatchBegin { generation });
    plan.push(PlanAction::NftAddTable {
        name: "hiawan".to_string(),
    });
    plan.push(PlanAction::NftAddChain {
        table: "hiawan".to_string(),
        name: "prerouting".to_string(),
    });

    let mut interfaces = BTreeSet::new();
    for (index, rule) in spec.rules.iter().enumerate() {
        plan.push(PlanAction::NftAddRule {
            table: "hiawan".to_string(),
            chain: "prerouting".to_string(),
            expr: format!("rule#{} {} -> {}", index, rule.name, rule.out),
        });
    }
    for (name, output) in &spec.outputs {
        if let Some(dev) = &output.device {
            if !interfaces.insert(dev.clone()) {
                return Err(CompileError::DuplicateInterface(dev.clone()));
            }
        }
        if let Some(tun) = &output.tun_interface_name {
            if !interfaces.insert(tun.clone()) {
                return Err(CompileError::DuplicateInterface(tun.clone()));
            }
        }
        if output.kind == OutputKind::Plugin
            && matches!(output.plugin.as_deref(), Some("fptn") | Some("box"))
        {
            if let Some(dns) = &output.vpn_dns {
                plan.push(PlanAction::DnsUpstream {
                    address: dns.clone(),
                    detour: Some(name.clone()),
                });
            }
        }
    }
    if let Some(dns) = &spec.dns {
        for server in &dns.servers {
            plan.push(PlanAction::DnsUpstream {
                address: server.address.clone(),
                detour: server.detour.clone(),
            });
        }
        plan.push(PlanAction::Dnat {
            from: dns.fakeip.clone(),
            to: "dns".to_string(),
        });
    }
    for p in resident_plugins(spec) {
        plan.push(PlanAction::PluginStart { name: p });
    }
    plan.push(PlanAction::NftBatchCommit { generation });
    Ok(plan)
}

#[cfg(test)]
mod tests;
