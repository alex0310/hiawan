//! Точка входа, аллокатор и panic-хук в виде проверяемых `no_std`-блоков.
//! Конкретные `extern "C"`-вызовы остаются в бинарнике: здесь только трейт
//! [`Syscalls`], чтобы всё можно было протестировать на хосте моками.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_char, CStr};
use core::ptr;

/// Системные операции, которые обязан предоставить бинарник.
pub trait Syscalls {
    /// Запись в файловый дескриптор (`fd = 2` для panic).
    fn write(&self, fd: i32, buf: &[u8]) -> isize;
    /// Невозврат: завершить процесс.
    fn abort(&self) -> !;
    /// `malloc` из musl (или `dlmalloc`).
    fn malloc(&self, size: usize) -> *mut u8;
    /// `free` из musl (или `dlmalloc`).
    fn free(&self, ptr: *mut u8);
}

/// musl `malloc` гарантирует выравнивание не более 16 байт. Большие запросы
/// отклоняются нулевым указателем вместо неопределённого поведения.
pub const MAX_ALIGN: usize = 16;

/// Глобальный аллокатор поверх предоставленных бинарником системных вызовов.
pub struct Allocator<S> {
    pub sys: S,
}

impl<S> Allocator<S> {
    pub const fn new(sys: S) -> Self {
        Self { sys }
    }
}

// SAFETY: `sys.malloc` — оформленный контракт `malloc` (нуль при ошибке),
// `sys.free` вызывается только на не-нулевом указателе, ранее полученном из
// того же `malloc`. Выравнивание >16 отклоняется, поэтому `Layout` соблюдён.
unsafe impl<S: Syscalls> GlobalAlloc for Allocator<S> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() > MAX_ALIGN || layout.size() == 0 {
            return ptr::null_mut();
        }
        self.sys.malloc(layout.size())
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if !ptr.is_null() {
            self.sys.free(ptr);
        }
    }
}

/// Приложение с sans-I/O логикой: бинарник реализует его на своём event loop.
pub trait Runtime {
    /// Вернуть код выхода процесса.
    fn run(&mut self, args: &[String]) -> i32;
}

/// Общая точка входа: `argv[0]` — имя программы, остальное — аргументы.
pub fn entry<R: Runtime>(runtime: &mut R, argv: &[&str]) -> i32 {
    if argv.is_empty() {
        return 2;
    }
    let args: Vec<String> = argv.iter().skip(1).map(|s| (*s).to_owned()).collect();
    runtime.run(&args)
}

/// Адаптер `argc`/`argv` C-рантайма. Плохой указатель или `argc <= 0` — код 2.
///
/// # Safety
/// `argv` должен указывать на массив из `argc` валидных NUL-терминированных
/// строк, живущих всё время вызова (как обычный `argv` из crt).
pub unsafe fn entry_from_c<R: Runtime, F: FnOnce() -> R>(
    argc: i32,
    argv: *const *const u8,
    make: F,
) -> i32 {
    if argc <= 0 || argv.is_null() {
        return 2;
    }
    let mut owned = Vec::with_capacity(argc as usize);
    for i in 0..argc as usize {
        let p = *argv.add(i);
        if p.is_null() {
            return 2;
        }
        let text = CStr::from_ptr(p.cast::<c_char>())
            .to_string_lossy()
            .into_owned();
        owned.push(text);
    }
    let argv: Vec<&str> = owned.iter().map(String::as_str).collect();
    let mut runtime = make();
    entry(&mut runtime, &argv)
}

/// Форматирование panic-сообщения: чистая функция, покрытая тестами.
pub fn format_panic(message: &str, file: &str, line: u32) -> String {
    format!("hiawan: panic at {file}:{line}: {message}\n")
}

/// Запись сообщения в лог и `abort()`. Атрибут `#[panic_handler]` ставится в
/// бинарнике; бинарник сам извлекает `message`/`location` из `PanicInfo`.
pub fn panic_handler<S: Syscalls>(message: &str, file: &str, line: u32, sys: &S) -> ! {
    let _ = sys.write(2, format_panic(message, file, line).as_bytes());
    sys.abort()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::rc::Rc;

    type Blocks = Rc<RefCell<Vec<(usize, usize)>>>;

    #[derive(Clone, Default)]
    struct Log {
        written: Rc<RefCell<Vec<u8>>>,
        freed: Rc<RefCell<Vec<usize>>>,
        aborted: Rc<RefCell<bool>>,
    }

    struct MockSys {
        log: Log,
        allocated: Blocks,
    }

    impl Syscalls for MockSys {
        fn write(&self, fd: i32, buf: &[u8]) -> isize {
            if fd == 2 {
                self.log.written.borrow_mut().extend_from_slice(buf);
            }
            buf.len() as isize
        }

        fn abort(&self) -> ! {
            *self.log.aborted.borrow_mut() = true;
            panic!("mock abort")
        }

        fn malloc(&self, size: usize) -> *mut u8 {
            let mut block = alloc::vec![0u8; size.max(1)];
            let ptr = block.as_mut_ptr();
            let cap = block.capacity();
            core::mem::forget(block);
            self.allocated.borrow_mut().push((ptr as usize, cap));
            ptr
        }

        fn free(&self, ptr: *mut u8) {
            self.log.freed.borrow_mut().push(ptr as usize);
            let block = {
                let mut blocks = self.allocated.borrow_mut();
                blocks
                    .iter()
                    .position(|p| p.0 == ptr as usize)
                    .map(|at| blocks.remove(at))
            };
            if let Some((p, cap)) = block {
                // SAFETY: блок создан в `malloc` ровно с этой ёмкостью.
                unsafe {
                    drop(Vec::from_raw_parts(p as *mut u8, 0, cap));
                }
            }
        }
    }

    fn mock() -> (MockSys, Log, Blocks) {
        let log = Log::default();
        let allocated = Rc::new(RefCell::new(Vec::new()));
        (
            MockSys {
                log: log.clone(),
                allocated: allocated.clone(),
            },
            log,
            allocated,
        )
    }

    struct EchoRuntime;

    impl Runtime for EchoRuntime {
        fn run(&mut self, args: &[String]) -> i32 {
            args.first().map(|a| a.len() as i32).unwrap_or(-1)
        }
    }

    #[test]
    fn entry_skips_program_name() {
        assert_eq!(entry(&mut EchoRuntime, &[]), 2);
        assert_eq!(entry(&mut EchoRuntime, &["prog"]), -1);
        assert_eq!(entry(&mut EchoRuntime, &["prog", "abcd"]), 4);
    }

    #[test]
    fn entry_from_c_validates_and_converts_argv() {
        let prog = b"prog\0";
        let arg = b"abcd\0";
        let argv = [prog.as_ptr(), arg.as_ptr()];
        let rc = unsafe { entry_from_c(2, argv.as_ptr(), || EchoRuntime) };
        assert_eq!(rc, 4);
        assert_eq!(unsafe { entry_from_c(0, argv.as_ptr(), || EchoRuntime) }, 2);
        assert_eq!(unsafe { entry_from_c(1, ptr::null(), || EchoRuntime) }, 2);
        let bad = [prog.as_ptr(), ptr::null()];
        assert_eq!(unsafe { entry_from_c(2, bad.as_ptr(), || EchoRuntime) }, 2);
    }

    #[test]
    fn allocator_uses_syscalls_and_rejects_bad_layouts() {
        use core::alloc::GlobalAlloc;
        let (sys, log, allocated) = mock();
        let alloc = Allocator::new(sys);
        let good = Layout::from_size_align(32, 8).unwrap();
        let ptr = unsafe { GlobalAlloc::alloc(&alloc, good) };
        assert!(!ptr.is_null());
        assert_eq!(allocated.borrow().len(), 1);
        unsafe { GlobalAlloc::dealloc(&alloc, ptr, good) };
        assert_eq!(log.freed.borrow().len(), 1);
        let second = unsafe { GlobalAlloc::alloc(&alloc, good) };
        assert!(!second.is_null());
        assert_eq!(allocated.borrow().len(), 1);
        unsafe { GlobalAlloc::dealloc(&alloc, second, good) };
        unsafe {
            GlobalAlloc::dealloc(&alloc, ptr::null_mut(), good);
        }
        assert_eq!(log.freed.borrow().len(), 2);
    }

    #[test]
    fn allocator_rejects_oversized_alignment_and_zero_size() {
        let (sys, _, _) = mock();
        let alloc = Allocator::new(sys);
        assert!(unsafe {
            GlobalAlloc::alloc(&alloc, Layout::from_size_align(8, MAX_ALIGN * 2).unwrap())
        }
        .is_null());
        assert!(
            unsafe { GlobalAlloc::alloc(&alloc, Layout::from_size_align(0, 1).unwrap()) }.is_null()
        );
    }

    #[test]
    fn panic_handler_logs_and_aborts() {
        let (sys, log, _) = mock();
        let result = catch_unwind(AssertUnwindSafe(|| {
            panic_handler("boom", "entry.rs", 7, &sys)
        }));
        assert!(result.is_err());
        let text = String::from_utf8(log.written.borrow().clone()).unwrap();
        assert!(text.contains("entry.rs:7: boom"));
        assert!(*log.aborted.borrow());
    }
}
