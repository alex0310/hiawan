#!/bin/sh
# §18: честная проверка mipsel-24kc без прошивки роутера.
#
# Rust std для mipsel-unknown-linux-musl — tier 3, поэтому обычный
# `cargo zigbuild --tests` здесь не работает. Используем nightly
# `-Z build-std=std,panic_abort` и тулчейн OpenWrt 24.10 (musl, soft-float),
# затем запускаем тесты под qemu-mipsel с сисрутом этого тулчейна.
#
#   HIAWAN_MIPSEL_SDK=/path/to/openwrt-sdk-24.10.5-ramips-... \
#   HIAWAN_QEMU_MIPSEL=/path/to/qemu-mipsel \
#   HIAWAN_NIGHTLY=nightly-2026-10-11 sh tools/emu-mipsel-check.sh
#
# При отсутствии SDK/QEMU/nightly/rust-src скрипт честно возвращает FAIL.
set -eu
cd "$(dirname "$0")/.."
REPO=$(pwd)
. "$REPO/tools/repro-env.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

SDK=${HIAWAN_MIPSEL_SDK:-}
[ -n "$SDK" ] && [ -d "$SDK" ] || fail "нужен HIAWAN_MIPSEL_SDK с тулчейном mipsel_24kc"
TOOLCHAIN=$(find "$SDK/staging_dir" -maxdepth 1 -type d -name 'toolchain-mipsel_*_musl' 2>/dev/null | head -n 1)
[ -n "$TOOLCHAIN" ] || fail "в SDK не найден toolchain-mipsel_*_musl"
TC="$TOOLCHAIN/bin"
[ -x "$TC/mipsel-openwrt-linux-musl-gcc" ] || fail "нет mipsel-openwrt-linux-musl-gcc"
[ -x "$TC/mipsel-openwrt-linux-musl-ar" ] || fail "нет mipsel-openwrt-linux-musl-ar"

QEMU=${HIAWAN_QEMU_MIPSEL:-}
[ -n "$QEMU" ] || QEMU=$(command -v qemu-mipsel-static 2>/dev/null || command -v qemu-mipsel 2>/dev/null || true)
[ -n "$QEMU" ] && [ -x "$QEMU" ] || fail "qemu-mipsel не найден (HIAWAN_QEMU_MIPSEL=...)"

command -v cargo >/dev/null 2>&1 || fail "cargo не найден"
command -v rustup >/dev/null 2>&1 || fail "rustup не найден"
NIGHTLY=${HIAWAN_NIGHTLY:-nightly}
rustup component list --toolchain "$NIGHTLY" --installed 2>/dev/null | grep -qx rust-src ||
    fail "rust-src не установлен для $NIGHTLY (rustup component add rust-src --toolchain $NIGHTLY)"

export CC_mipsel_unknown_linux_musl="$TC/mipsel-openwrt-linux-musl-gcc"
export AR_mipsel_unknown_linux_musl="$TC/mipsel-openwrt-linux-musl-ar"
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER="$TC/mipsel-openwrt-linux-musl-gcc"
export STAGING_DIR="$TOOLCHAIN"

TARGET=mipsel-unknown-linux-musl
BUILD_FLAGS="--target $TARGET -Z build-std=std,panic_abort"
# shellcheck disable=SC2086
cargo +"$NIGHTLY" test --no-run $BUILD_FLAGS -p hiawan-core >/dev/null
# shellcheck disable=SC2086
cargo +"$NIGHTLY" build --release $BUILD_FLAGS \
    -p hiawan-steerd -p hiawan-ctl -p hiawan-masque \
    -p hiawan-plugin-dnsd -p hiawan-plugin-fptn -p hiawan-plugin-awg --bins >/dev/null

TEST_BIN=$(find "$REPO/target/$TARGET/debug" -type f -name 'hiawan_core-*' -perm -u+x \
    ! -name '*.d' 2>/dev/null | head -n 1)
[ -n "$TEST_BIN" ] || fail "тестовый бинарник hiawan-core для mipsel не найден"

ART="$REPO/emu/artifacts/uart-mipsel.log"
mkdir -p "$(dirname "$ART")"
"$QEMU" -L "$TOOLCHAIN" "$TEST_BIN" >"$ART" 2>&1
RESULT=$(grep -E '^test result:' "$ART" | tail -n 1)
printf '%s\n' "$RESULT" | grep -qE 'test result: ok\. [0-9]+ passed; 0 failed; 0 ignored' ||
    fail "тесты в qemu-mipsel не зелёные: $RESULT"

COUNT=$(printf '%s\n' "$RESULT" | awk '{print $4}')
BINS=0
for b in hiawan-steerd hiawan-ctl hiawan-masque plugin-dnsd plugin-fptn plugin-awg; do
    [ -x "$REPO/target/$TARGET/release/$b" ] || fail "нет бинарника $b"
    file "$REPO/target/$TARGET/release/$b" | grep -q 'ELF 32-bit.*MIPS' ||
        fail "$b не является mipsel ELF"
    BINS=$((BINS + 1))
done

printf '{"profile":"mipsel-24kc","backend":"qemu-user","target":"%s","ok":true,"tests":%s,"binaries":%s,"uart_log_path":"emu/artifacts/uart-mipsel.log"}\n' \
    "$TARGET" "$COUNT" "$BINS"
echo "OK: $COUNT тестов hiawan-core и $BINS бинарников проверены под qemu-mipsel" >&2
