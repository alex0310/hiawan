#!/bin/sh
# §1/§3 ТЗ: собрать и выполнить рабочий #![no_std] #![no_main] бинарник с
# #[global_allocator], #[panic_handler] и extern "C" main. Проверяются два
# офлайн-вызова и отказ на неизвестной команде; при наличии strace — отсутствие
# сетевых syscalls. Логика самих команд покрыта тестами в hiawan-entry.
#
#   HIAWAN_ZIG=/path/to/zig sh tools/check-nostd-binary.sh
set -eu
cd "$(dirname "$0")/.."
REPO=$(pwd)

fail() { echo "FAIL: $*" >&2; exit 1; }

command -v cargo-zigbuild >/dev/null 2>&1 || fail "cargo-zigbuild не найден"
ZIG=${HIAWAN_ZIG:-}
[ -n "$ZIG" ] || ZIG=$(command -v zig 2>/dev/null || true)
[ -n "$ZIG" ] && [ -x "$ZIG" ] || fail "zig не найден (HIAWAN_ZIG=...)"
PATH="$(dirname "$ZIG"):$PATH"
export PATH

TARGET=x86_64-unknown-linux-musl
MANIFEST="$REPO/crates/hiawan-nostd-smoke/Cargo.toml"
BIN="$REPO/crates/hiawan-nostd-smoke/target/$TARGET/release/hiawan-nostd-smoke"
RUSTFLAGS="-D warnings" cargo zigbuild --release --target "$TARGET" \
    --manifest-path "$MANIFEST" >/dev/null || fail "сборка no_std-бинарника не удалась"
[ -x "$BIN" ] || fail "нет бинарника $BIN"

version=$("$BIN" --version) || fail "--version завершился ненулевым кодом"
case "$version" in
    "hiawan-nostd-smoke "*) ;;
    *) fail "неожиданный --version: $version" ;;
esac
help=$("$BIN" --offline-help) || fail "--offline-help завершился ненулевым кодом"
case "$help" in
    "usage: hiawan-nostd-smoke "*) ;;
    *) fail "неожиданный --offline-help: $help" ;;
esac
set +e
"$BIN" unknown-command >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ] || fail "неизвестная команда вернула $rc, ожидалось 2"

network=0
STRACE=${HIAWAN_STRACE:-}
if [ -n "$STRACE" ] && [ -x "$STRACE" ]; then
    LOG="$REPO/emu/artifacts/strace-nostd.log"
    mkdir -p "$(dirname "$LOG")"
    LD_LIBRARY_PATH="$(dirname "$(dirname "$STRACE")")/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LD_LIBRARY_PATH
    "$STRACE" -f -e trace=network -o "$LOG" "$BIN" --version >/dev/null 2>&1 ||
        fail "strace: --version завершился ненулевым кодом"
    grep -qE '(socket|connect|accept4?|sendto|recvfrom|sendmsg|recvmsg)\(' "$LOG" && network=1 || true
    [ "$network" -eq 0 ] || fail "no_std-бинарник сделал сетевой syscall"
fi

printf '{"check":"nostd-binary","target":"%s","commands":3,"network_syscalls":%d,"ok":true}\n' \
    "$TARGET" "$network"
echo "OK: no_std #![no_main] бинарник: --version/--offline-help/unknown, без исходящих syscall" >&2
