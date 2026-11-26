#!/bin/sh
# §18: CI-проверка mipsel-24kc через реальный SDK OpenWrt 24.10 и qemu-user.
#
# Скачивает SDK, затем запускает tools/emu-mipsel-check.sh (nightly
# -Z build-std + тесты hiawan-core + 5 userspace-бинарников под qemu-mipsel).
# Локально можно подставить уже распакованный SDK через HIAWAN_CI_SDK.
#
#   HIAWAN_CI_SDK=/path/to/openwrt-sdk-24.10.5-ramips-mt76x8-... \
#   HIAWAN_QEMU_MIPSEL=/usr/bin/qemu-mipsel-static \
#   HIAWAN_NIGHTLY=nightly-2026-10-11 sh tools/ci-mipsel-check.sh
set -eu
cd "$(dirname "$0")/.."
REPO=$(pwd)
. "$REPO/tools/repro-env.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

SDK_URL=${HIAWAN_CI_SDK_URL:-https://downloads.openwrt.org/releases/24.10.5/targets/ramips/mt76x8/openwrt-sdk-24.10.5-ramips-mt76x8_gcc-13.3.0_musl.Linux-x86_64.tar.zst}
QEMU=${HIAWAN_QEMU_MIPSEL:-}
[ -n "$QEMU" ] || QEMU=$(command -v qemu-mipsel-static 2>/dev/null || command -v qemu-mipsel 2>/dev/null || true)
[ -n "$QEMU" ] && [ -x "$QEMU" ] || fail "qemu-mipsel не найден (HIAWAN_QEMU_MIPSEL=...)"

WORK=
cleanup() { [ -z "$WORK" ] || rm -rf "$WORK"; }
trap cleanup EXIT HUP INT TERM

if [ -n "${HIAWAN_CI_SDK:-}" ]; then
    SDK=$HIAWAN_CI_SDK
    [ -d "$SDK" ] && [ -f "$SDK/Makefile" ] || fail "HIAWAN_CI_SDK не содержит SDK: $SDK"
else
    for tool in curl tar; do
        command -v "$tool" >/dev/null 2>&1 || fail "утилита $tool не найдена"
    done
    WORK=$(mktemp -d /tmp/hiawan-ci-mipsel.XXXXXX)
    chmod 700 "$WORK"
    curl -fsSL --retry 2 --max-time 900 -o "$WORK/sdk.tar.zst" "$SDK_URL" ||
        fail "SDK не скачан: $SDK_URL"
    tar --zstd -xf "$WORK/sdk.tar.zst" -C "$WORK" || fail "SDK не распакован: $SDK_URL"
    SDK=$(find "$WORK" -maxdepth 1 -type d -name 'openwrt-sdk-*' | head -n 1)
    [ -n "$SDK" ] && [ -f "$SDK/Makefile" ] || fail "в архиве нет openwrt-sdk-*"
fi

REPORT=$(HIAWAN_MIPSEL_SDK="$SDK" HIAWAN_QEMU_MIPSEL="$QEMU" \
    sh "$REPO/tools/emu-mipsel-check.sh")
printf '%s\n' "$REPORT"
echo "OK: CI-проверка mipsel-24kc пройдена (SDK: $(basename "$SDK"))" >&2
