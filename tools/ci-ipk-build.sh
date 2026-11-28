#!/bin/sh
# CI-сборка userspace `.ipk` для OpenWrt 24.10/opkg (aarch64_cortex-a53).
# Отличается от ci-sdk-build.sh тем, что kmod не нужен (модуль собран под 6.12
# и в 24.10 несовместим), а пакеты упаковываются напрямую build-ipks.sh без SDK.
#
#   HIAWAN_CI_ZIG=/path/to/zig HIAWAN_CI_OUT=ci-artifacts/ipk-24.10 \
#     sh tools/ci-ipk-build.sh
#
# Для локальной проверки упаковки без zig: HIAWAN_CI_PREBUILT=1 (требует уже
# собранные бинарники в target/<RUST_TARGET>/release). В CI переменная не
# выставляется — сборка всегда полная.
set -eu
cd "$(dirname "$0")/.."
REPO=$(pwd)
# §12: epoch/флаги репросборки одинаковы для cargo и упаковщика.
. "$REPO/tools/repro-env.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

for tool in cargo rustup find sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || fail "утилита $tool не найдена"
done

RUST_TARGET=${HIAWAN_CI_RUST_TARGET:-aarch64-unknown-linux-musl}
ARCH=${HIAWAN_CI_ARCH:-aarch64_cortex-a53}
OUT=${HIAWAN_CI_OUT:-$REPO/ci-artifacts/ipk-$ARCH}
PREBUILT=${HIAWAN_CI_PREBUILT:-0}

if [ "$PREBUILT" = 1 ]; then
    for bin in hiawan-steerd hiawan-ctl hiawan-masque plugin-dnsd plugin-fptn plugin-box plugin-awg; do
        [ -x "$REPO/target/$RUST_TARGET/release/$bin" ] ||
            fail "нет готового бинарника $bin (HIAWAN_CI_PREBUILT=1)"
    done
else
    command -v cargo-zigbuild >/dev/null 2>&1 || fail "cargo-zigbuild не найден"
    ZIG=${HIAWAN_CI_ZIG:-}
    [ -n "$ZIG" ] || ZIG=$(command -v zig 2>/dev/null || true)
    [ -n "$ZIG" ] && [ -x "$ZIG" ] || fail "zig не найден"
    PATH="$(dirname "$ZIG"):$PATH"
    export PATH
    rustup target add "$RUST_TARGET"
    RUSTFLAGS="-D warnings" cargo zigbuild --release --target "$RUST_TARGET" \
        -p hiawan-steerd -p hiawan-ctl -p hiawan-masque \
        -p hiawan-plugin-dnsd -p hiawan-plugin-fptn -p hiawan-plugin-box -p hiawan-plugin-awg --bins
fi

mkdir -p "$OUT"
rm -f "$OUT"/*.ipk "$OUT"/SHA256SUMS
HIAWAN_SRC="$REPO" TARGET="$RUST_TARGET" ARCH="$ARCH" OUT="$OUT" \
    sh "$REPO/tools/build-ipks.sh"

COUNT=$(find "$OUT" -maxdepth 1 -type f -name '*.ipk' | wc -l)
[ "$COUNT" -eq 7 ] || fail "ожидалось 7 .ipk, получено $COUNT"
(cd "$OUT" && sha256sum -c SHA256SUMS >/dev/null) || fail "SHA256SUMS не сходится"
printf '{"arch":"%s","rust_target":"%s","prebuilt":%s,"packages":%s,"out":"%s"}\n' \
    "$ARCH" "$RUST_TARGET" "$PREBUILT" "$COUNT" "$OUT"
echo "OK: CI .ipk-сборка $ARCH завершена, пакетов=$COUNT" >&2
