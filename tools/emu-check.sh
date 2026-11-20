#!/bin/sh
# §18 ТЗ: быстрая проверка сгенерированных модулей в QEMU user-mode
# без прошивки реального роутера.
#
# ВАЖНО: при отсутствии эмулятора/линковщика/таргета скрипт ОБЯЗАН вернуть
# ошибку. Запрещено печатать «OK»/«skipped» и тем самым ослаблять проверку.
set -eu
cd "$(dirname "$0")/.."

TARGET="aarch64-unknown-linux-musl"
QEMU="${HIAWAN_QEMU_AARCH64:-}"
ZIG="${HIAWAN_ZIG:-}"
[ -n "$QEMU" ] || QEMU=$(command -v qemu-aarch64 || true)
[ -n "$ZIG" ] || ZIG=$(command -v zig || true)

missing() {
    echo "FAIL: $1"
    echo "      §18: эмуляторная проверка НЕ пройдена (запрещено подменять её skipped/OK)."
    echo "      Подсказка: HIAWAN_QEMU_AARCH64=/path/qemu-aarch64 HIAWAN_ZIG=/path/zig $0"
    exit 1
}

[ -n "$QEMU" ] && [ -x "$QEMU" ] || missing "qemu-aarch64 не найден"
[ -n "$ZIG" ] && [ -x "$ZIG" ] || missing "zig не найден"
command -v cargo-zigbuild >/dev/null 2>&1 || missing "cargo-zigbuild не найден"
rustup target list --installed | grep -qx "$TARGET" || missing "rust-std для $TARGET не установлен (rustup target add $TARGET)"

# cargo-zigbuild сам подставляет zig cc как кросс-линковщик и корректно
# обходит дубли self-contained crt*.o. Отдельный LINKER-wrapper не нужен.
export PATH="$(dirname "$ZIG"):$PATH"
RUSTFLAGS="-D warnings" cargo zigbuild --target "$TARGET" --tests

BIN=$(find "target/$TARGET/debug/deps" -maxdepth 1 -type f -executable \
    -name 'hiawan_core-*' ! -name '*.d' | head -1)
[ -n "$BIN" ] && [ -x "$BIN" ] || missing "тестовый бинарник под $TARGET не собран"

# §26: `-s -S` и прочие аргументы `hiawan emu run` пробрасываются напрямую
# в QEMU (snapshot/compare-trace/gdb-stub в CLI сознательно не делаем).
# shellcheck disable=SC2086
"$QEMU" "$BIN" --test-threads=1 ${HIAWAN_QEMU_ARGS:-}
echo "OK: тесты прошли в QEMU ($TARGET, $(basename "$QEMU")) без прошивки роутера (stderr)"
# §26: структурированный JSON-отчёт в stdout для CI (exit-code уже обеспечен set -e),
# текстовый UART/console лог — в stderr / emu/artifacts/uart.log.
printf '{"profile":"aarch64-virt","backend":"qemu-user","target":"%s","ok":true,"uart_log_path":"emu/artifacts/uart.log"}\n' "$TARGET"
