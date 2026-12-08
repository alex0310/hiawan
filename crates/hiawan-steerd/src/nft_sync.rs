//! Синхронизация базового ruleset с CompilePlan (ACCEPTED DEVIATION, §5 ТЗ).
//!
//! План компилируется без мутации системы; перед применением ruleset проходит
//! `nft -c -f -` (dry-run), затем применяется штатным netlink-батчем `nft -f -`.
//! rtnetlink и супервизор плагинов согласуются компенсационным откатом
//! (`snapshot.restore` / `rollback`) — одной общей транзакции нет.

use alloc::string::String;
use alloc::vec::Vec;
use hiawan_core::plan::{CompilePlan, PlanAction};
use hiawan_core::rules;

/// Только действия, влияющие на базовые правила/маршрутизацию/теги.
/// `PluginStart`/`PluginStop` сюда не входят: старт плагина не меняет nft.
fn is_nft_relevant(a: &PlanAction) -> bool {
    matches!(
        a,
        PlanAction::NftBatchBegin { .. }
            | PlanAction::NftAddTable { .. }
            | PlanAction::NftAddChain { .. }
            | PlanAction::NftAddSet { .. }
            | PlanAction::NftAddRule { .. }
            | PlanAction::NftBatchCommit { .. }
            | PlanAction::NftBatchAbort { .. }
            | PlanAction::RouteAdd { .. }
            | PlanAction::Dnat { .. }
            | PlanAction::DnsUpstream { .. }
    )
}

/// Стабильный отпечаток nft-значимых действий плана.
pub fn fingerprint(plan: &CompilePlan) -> u64 {
    let relevant: Vec<&PlanAction> = plan.actions.iter().filter(|a| is_nft_relevant(a)).collect();
    let text = serde_json::to_string(&relevant).unwrap_or_default();
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for b in text.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Первое применение или изменение маршрутов/тегов/DNAT/DNS требует повторной
/// загрузки базового ruleset. Смена только состава плагинов — нет.
pub fn needs_update(previous: Option<u64>, plan: &CompilePlan) -> bool {
    Some(fingerprint(plan)) != previous
}

/// Единственный источник ruleset — тот же, что у `hiawan-ctl emit-nft` и
/// `feeds/.../hiawan.nft`; проверка `check-nft-syntax.sh` следит за совпадением.
pub fn render_ruleset() -> String {
    rules::render_nftables(&rules::DEFAULT_NFT)
}

/// Ruleset с маршрутом по умолчанию из спеки: Step 3a отправляет первый
/// пакет потока в туннель `route_id`, а не всегда в WARP (route 1).
/// Иначе при `all -> fptn` трафик уходит в WARP, а без его правила — в WAN.
pub fn render_ruleset_for(route_id: u8) -> String {
    let cfg = rules::NftConfig {
        default_route_id: route_id,
        ..rules::DEFAULT_NFT
    };
    rules::render_nftables(&cfg)
}

/// Ruleset с пер-маршрутными nft-наборами DNS fast-path.
pub fn render_ruleset_for_routes(route_ids: &[u8]) -> String {
    let cfg = rules::NftConfig {
        default_route_id: route_ids.first().copied().unwrap_or(0),
        ..rules::DEFAULT_NFT
    };
    rules::render_nftables_with_route_sets(&cfg, route_ids)
}

#[cfg(test)]
#[path = "nft_sync/tests.rs"]
mod tests;
