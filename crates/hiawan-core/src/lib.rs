//! `hiawan-core` — ядро-компилятор: разбор JSON-спеки, строгая валидация и
//! построение детерминированного плана применения.
//!
//! В рабочей сборке крейт `#![no_std]` + `alloc`. В тестах включается `std`,
//! чтобы unit-тесты запускались на host-таргете без целевого роутера.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod awg_conf;
pub mod awg_range;
pub mod awg_validate;
pub mod compile;
pub mod dns_cache;
pub mod dpi;
pub mod emu;
pub mod engine;
pub mod explain;
pub mod hostlist;
pub mod ipc;
pub mod logbuf;
pub mod mark;
pub mod metrics;
pub mod model;
pub mod plan;
pub mod route_policy;
pub mod rules;
pub mod secret;
pub mod spec;
pub mod verdict;

pub use compile::{compile, CompileError};
pub use emu::{render_emu_report, EmuReport, EMU_COMMANDS};
pub use logbuf::{LogEntry, LogLevel, LogRing};
pub use mark::{apply_mark, HIAWAN_MARK_MASK};
pub use model::{OutputKind, Pick, Spec};
pub use plan::{CompilePlan, PlanAction};
pub use rules::{
    render_ip_rules, render_nftables, render_route, render_routes, IpRuleSpec, RouteFamily,
    RouteSpec, DEFAULT_NFT,
};
pub use spec::{parse_spec, SpecError};
pub use verdict::{apply_verdict, Verdict};
