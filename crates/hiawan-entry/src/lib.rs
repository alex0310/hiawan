//! Переиспользуемые `no_std`-заготовки точки входа (§1/§3 ТЗ).
//!
//! Крейт не содержит конкретных libc-вызовов: бинарник обязан передать тонкую
//! реализацию [`Syscalls`] (обычно `extern "C"`-обёртки над `malloc`/`free`/
//! `write`/`abort`). Вся остальная логика — sans-I/O и покрывается unit-тестами
//! на host-таргете, где `cfg(test)` включает `std`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod entry;

pub use entry::{entry, entry_from_c, format_panic, panic_handler, Allocator, Runtime, Syscalls};
