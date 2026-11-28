//! Рабочий шаблон `no_std`-бинарника (§1/§3 ТЗ): `#![no_main]`,
//! `#[global_allocator]`, `#[panic_handler]` и `extern "C" main`.
//! Вся тестируемая логика живёт в `hiawan-entry`; здесь только тонкий слой
//! `extern "C"`-вызовов musl, поэтому unit-тесты бинарнику не нужны.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use core::ffi::c_char;
use core::panic::PanicInfo;
use hiawan_entry::{entry_from_c, panic_handler, Allocator, Runtime, Syscalls};

extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn free(ptr: *mut u8);
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    fn abort() -> !;
}

struct Libc;

impl Syscalls for Libc {
    fn write(&self, fd: i32, buf: &[u8]) -> isize {
        // SAFETY: указатель и длина validity-буфера `buf`, живут весь вызов.
        unsafe { write(fd, buf.as_ptr(), buf.len()) }
    }

    fn abort(&self) -> ! {
        // SAFETY: `abort()` не возвращается и не требует аргументов.
        unsafe { abort() }
    }

    fn malloc(&self, size: usize) -> *mut u8 {
        // SAFETY: контракт `malloc` — нуль при ошибке, иначе блок нужного размера.
        unsafe { malloc(size) }
    }

    fn free(&self, ptr: *mut u8) {
        // SAFETY: `ptr` получен из того же `malloc` через `hiawan-entry`.
        unsafe { free(ptr) }
    }
}

// SAFETY: `Libc::malloc`/`free` реализуют контракт системного аллокатора;
// выравнивание >16 отклоняется самим `Allocator`.
#[global_allocator]
static ALLOCATOR: Allocator<Libc> = Allocator::new(Libc);

/// `core`/`alloc` поставляются предварительно собранными с `panic=unwind`.
/// Эти символы не вызываются при `panic=abort`, но нужны линковщику.
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

/// Недостижимо: при `panic=abort` unwinding отключён.
#[no_mangle]
pub extern "C" fn _Unwind_Resume() -> ! {
    unsafe { abort() }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    let message = format!("{}", info.message());
    let file = info.location().map(|l| l.file()).unwrap_or("?");
    let line = info.location().map(|l| l.line()).unwrap_or(0);
    panic_handler(&message, file, line, &Libc)
}

struct Smoke;

impl Runtime for Smoke {
    fn run(&mut self, args: &[String]) -> i32 {
        match args.first().map(String::as_str) {
            Some("--version") => {
                // `format!` проверяет, что #[global_allocator] реально работает.
                let text = format!("hiawan-nostd-smoke {}\n", env!("CARGO_PKG_VERSION"));
                let _ = Libc.write(1, text.as_bytes());
                0
            }
            Some("--offline-help") => {
                let text = "usage: hiawan-nostd-smoke --version|--offline-help\n";
                let _ = Libc.write(1, text.as_bytes());
                0
            }
            _ => 2,
        }
    }
}

/// musl crt вызывает эту точку входа после своей инициализации.
///
/// # Safety
/// `argv` — стандартный массив NUL-терминированных строк длиной `argc`.
#[no_mangle]
pub unsafe extern "C" fn main(argc: i32, argv: *const *const c_char) -> i32 {
    entry_from_c(argc, argv.cast::<*const u8>(), || Smoke)
}
