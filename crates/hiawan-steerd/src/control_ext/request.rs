//! Перечисление расширенных ctl-методов: только данные и их поля с ограничениями.

use std::string::String;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedRequest {
    ApplyDryRun {
        spec: Option<String>,
    },
    Diag,
    Explain {
        query: String,
    },
    PluginList,
    PluginRemove {
        name: String,
    },
    Metrics,
    SnapshotSave,
    SnapshotRestore {
        name: Option<String>,
    },
    SnapshotList,
    Rollback,
    Shutdown,
    Events {
        limit: usize,
    },
    /// Чтение/валидация/запись спки и её схема — контракт для LuCI (JSON-only).
    SpecGet,
    SpecValidate {
        text: Option<String>,
        path: Option<String>,
    },
    SpecSet {
        text: Option<String>,
        path: Option<String>,
    },
    SpecApply {
        text: Option<String>,
        path: Option<String>,
    },
    SpecSchema,
    ListGet {
        name: String,
    },
    ListExists {
        name: String,
    },
    ListSave {
        name: String,
        content: Option<String>,
        path: Option<String>,
        apply: bool,
        target_out: Option<String>,
    },
    ListDelete {
        name: String,
    },
    TargetsList,
    ListFetchUrl {
        url: String,
    },
    AwgParseConf {
        text: Option<String>,
        path: Option<String>,
    },
    AwgImport {
        name: String,
        text: Option<String>,
        path: Option<String>,
        apply: bool,
    },
    /// Конфигурация WARP/MASQUE для окна просмотра (секреты скрыты).
    WarpConfig,
    /// Сохранение отредактированного JSON профиля WARP/MASQUE.
    WarpConfigSave {
        text: String,
    },
    /// Профиль WARP/MASQUE с секретами для модального редактора.
    WarpConfigEdit,
    WarpInstall,
    WarpRemove,
    WarpPkgStatus,
    /// Конфигурация AWG с раскрытыми `file:`-секретами для модального редактора.
    AwgConfigEdit,
    AwgInstall,
    AwgRemove,
    AwgPkgStatus,
    /// Подъём/опускание AWG и его статус (one-shot конфигуратор).
    AwgUp,
    AwgDown,
    AwgStatus,
    /// Удалить AWG-output и его файл с приватным ключом.
    AwgDelete {
        name: String,
    },
    Zapret2Install,
    Zapret2Remove,
    Zapret2Status,
    WarpProfileCreate,
    WarpProfileDelete,
    WarpProfileStatus,
    /// Сохранить кольцевой журнал в файл /etc/hiawan/logs/ (имя генерирует демон).
    LogsSave,
    /// Очистить кольцевой журнал в памяти.
    LogsClear,
    /// Реальный тест маршрута/пинга/доступности для домена или IP из LuCI.
    RouteTest {
        query: String,
    },
    FptnUp,
    FptnDown,
    FptnInstall,
    FptnRemove,
    FptnPkgStatus,
    /// Полная сетевая диагностика FPTN (логин → DNS → WS → IP).
    FptnCheckNet {
        sni: String,
        bypass_method: String,
        preferred_server: String,
        timeout_ms: u64,
    },
    FptnTokenDelete {
        name: String,
    },
    DnsTest {
        index: usize,
        address: Option<String>,
    },
    Zapret2ListFiles,
    Zapret2ListGet {
        name: String,
    },
    Zapret2ListSave {
        name: String,
        text: String,
    },
    ZapretAutoGet,
    ZapretAutoSet {
        enabled: bool,
    },
    ZapretAutoRemove {
        name: String,
    },
}
