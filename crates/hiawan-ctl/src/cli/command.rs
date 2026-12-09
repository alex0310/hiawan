//! Типы команд `hiawan-ctl`: только данные, без системных вызовов.

use super::{EmuAction, ListAction, MasqueAction, TunnelAction, WarpAction};
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Импортировать `.conf` WireGuard/AmneziaWG в `outputs.<iface>` спеки.
    AwgSpec {
        conf: String,
        iface: String,
        spec: String,
    },
    EmitNft {
        route_id: Option<u8>,
        /// Dry-run: проверить сгенерированный ruleset через `nft -c -f -`
        /// (выявляет ошибки синтаксиса и `Not supported` от ядра до применения).
        check: bool,
    },
    EmitIpRules {
        v4_table: u32,
        v6_table: u32,
    },
    Logs {
        min_level: u8,
        limit: usize,
    },
    /// Перечитать и применить спеку плагинов через control-сокет steerd.
    /// `--dry-run` показывает план, не меняя состояние.
    Apply {
        dry_run: bool,
        spec: Option<String>,
    },
    /// Полный статус демона (§6 ТЗ).
    Status,
    /// Офлайн-диагностика: без сети и без обращения к плагинам.
    Diag,
    /// Объяснить, какое правило спеки победило для домена/IP.
    Explain {
        query: String,
    },
    PluginList,
    PluginRemove {
        name: String,
    },
    /// Метрики через ctl-сокет (основной канал — TCP 127.0.0.1:9842).
    Metrics,
    SnapshotSave,
    SnapshotRestore,
    Rollback,
    Shutdown,
    Events {
        limit: usize,
    },
    /// Статус/подъём/опускание туннеля через демона.
    Tunnel {
        action: TunnelAction,
    },
    /// Сетевая диагностика FPTN через демона: токен не передаётся в argv.
    FptnCheck {
        sni: Option<String>,
        bypass_method: Option<String>,
        preferred_server: Option<String>,
        timeout_ms: Option<u64>,
    },
    /// Машиночитаемая схема spec.json (JSON Schema 2020-12).
    SpecSchema,
    /// Добавить DNS upstream в spec.json (URI раскладывается в структурированные поля).
    UpstreamAdd {
        uri: String,
        spec: String,
        detour: Option<String>,
        bootstrap: Option<String>,
        sni: Option<String>,
        ipv4_only: bool,
        ipv6_only: bool,
    },
    /// Повторно резолвить и проверить upstream с origin_url.
    UpstreamRefresh {
        spec: String,
        bootstrap: Option<String>,
        ipv4_only: bool,
        ipv6_only: bool,
    },
    Warp {
        action: WarpAction,
        profile: String,
        license: Option<String>,
        license_file: Option<String>,
        obfuscation: bool,
        apply: bool,
        once: bool,
        interval_sec: u64,
        endpoint_ip: Option<String>,
    },
    /// MASQUE-транспорт WARP: `warp masque <register|up|down|probe|status>`.
    WarpMasque {
        action: MasqueAction,
        /// WARP-профиль (вход для register).
        profile: String,
        /// Секретный профиль MASQUE (0600).
        config: String,
        apply: bool,
        once: bool,
        interval_sec: u64,
        endpoint_ip: Option<String>,
        port: Option<u16>,
        timeout_sec: u64,
    },
    Emu {
        action: EmuAction,
        profile: Option<String>,
        json: bool,
        passthrough: Vec<String>,
    },
    /// Произвольный JSON-RPC метод к ctl-сокету (тонкий адаптер для rpcd/LuCI).
    Rpc {
        method: String,
        params: Option<String>,
    },
    List {
        action: ListAction,
    },
    Help,
    Version,
}
