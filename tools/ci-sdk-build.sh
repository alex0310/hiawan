#!/bin/sh
# Настоящая сборка артефактов для CI-матрицы (без echo-заглушек):
#   * userspace — cargo zigbuild под HIAWAN_CI_RUST_TARGET + make SDK feed;
#   * kmod — сборка hiawan.ko под заголовки ядра выбранного SDK.
# Для mipsel_24kc Rust std недоступен (tier 3): честно строим только kmod и
# передаём в отчёте "userspace":false, а не притворяемся полной сборкой.
#
#   HIAWAN_CI_ARCH=aarch64_cortex-a53 \
#   HIAWAN_CI_SDK_URL=https://.../openwrt-sdk-...tar.zst \
#   HIAWAN_CI_RUST_TARGET=aarch64-unknown-linux-musl \
#   HIAWAN_CI_CROSS=aarch64-openwrt-linux-musl- sh tools/ci-sdk-build.sh
set -eu
cd "$(dirname "$0")/.."
REPO=$(pwd)
# §12: детерминированная эпоха и отключение инкремента для всех таргетов.
. "$REPO/tools/repro-env.sh"

ARCH="${HIAWAN_CI_ARCH:?HIAWAN_CI_ARCH обязателен}"
SDK_URL="${HIAWAN_CI_SDK_URL:?HIAWAN_CI_SDK_URL обязателен}"
RUST_TARGET="${HIAWAN_CI_RUST_TARGET:-}"
CROSS="${HIAWAN_CI_CROSS:-}"
LINUX_ARCH="${HIAWAN_CI_LINUX_ARCH:-}"
ZIG="${HIAWAN_CI_ZIG:-}"
OUT="${HIAWAN_CI_OUT:-$REPO/ci-artifacts/$ARCH}"
JOBS="${HIAWAN_CI_JOBS:-2}"
WORK=$(mktemp -d /tmp/hiawan-ci-sdk.XXXXXX)
chmod 700 "$WORK"

fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() {
    [ "${HIAWAN_CI_KEEP:-0}" = 1 ] || rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

for tool in curl tar make find mkdir cp sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || fail "утилита $tool не найдена"
done
mkdir -p "$OUT"
# Чистим только наши артефакты: повторный прогон не должен включать
# stale-файлы в отчёт и контрольные суммы.
rm -f "$OUT"/hiawan* "$OUT"/SHA256SUMS

PREBUILT=${HIAWAN_CI_PREBUILT:-0}
if [ -n "$RUST_TARGET" ]; then
    # userspace собирается один раз на rust_target в отдельном CI-джобе и
    # переиспользуется всеми архитектурами с этим же target (P5).
    if [ "$PREBUILT" = 1 ]; then
        for bin in hiawan-steerd hiawan-ctl hiawan-masque hiawan-box-connector \
                   plugin-dnsd plugin-fptn fptn-tcp-probe plugin-box plugin-awg; do
            [ -x "$REPO/target/$RUST_TARGET/release/$bin" ] ||
                fail "нет готового бинарника $bin (HIAWAN_CI_PREBUILT=1)"
        done
    else
        command -v rustup >/dev/null 2>&1 || fail "rustup не найден"
        command -v cargo-zigbuild >/dev/null 2>&1 || fail "cargo-zigbuild не найден"
        [ -n "$ZIG" ] || ZIG=$(command -v zig 2>/dev/null || true)
        [ -n "$ZIG" ] && [ -x "$ZIG" ] || fail "zig не найден"
        PATH="$(dirname "$ZIG"):$PATH"
        export PATH
        rustup target add "$RUST_TARGET"
        RUSTFLAGS="-D warnings" cargo zigbuild --release --target "$RUST_TARGET" \
            -p hiawan-steerd -p hiawan-ctl -p hiawan-masque -p hiawan-box-connector \
            -p hiawan-plugin-dnsd -p hiawan-plugin-fptn -p hiawan-plugin-box -p hiawan-plugin-awg --bins
    fi
    export HIAWAN_SRC="$REPO"
fi

SDK_CACHE=${HIAWAN_CI_SDK_CACHE:-}
if [ -n "${HIAWAN_CI_SDK:-}" ]; then
    SDK="$HIAWAN_CI_SDK"
else
    if [ -n "$SDK_CACHE" ] && [ -s "$SDK_CACHE" ]; then
        cp "$SDK_CACHE" "$WORK/sdk.tar.zst"
    else
        curl -fsSL --retry 2 --max-time 900 -o "$WORK/sdk.tar.zst" "$SDK_URL" ||
            fail "SDK не скачан: $SDK_URL"
        if [ -n "$SDK_CACHE" ]; then
            mkdir -p "$(dirname "$SDK_CACHE")"
            cp "$WORK/sdk.tar.zst" "$SDK_CACHE" || true
        fi
    fi
    tar --zstd -xf "$WORK/sdk.tar.zst" -C "$WORK"
    SDK=$(find "$WORK" -maxdepth 1 -type d -name 'openwrt-sdk-*' | head -n 1)
fi
[ -n "$SDK" ] && [ -f "$SDK/Makefile" ] || fail "SDK не распакован"

mkdir -p "$SDK/host"

# Сохраняем базовый feed из SDK (иначе package/kernel/linux не собирается) и
# добавляем только наш feed; сетевые git-фиды обновлять не нужно.
cp "$SDK/feeds.conf.default" "$SDK/feeds.conf"
printf 'src-link hiawan %s\n' "$REPO/feeds/hiawan" >>"$SDK/feeds.conf"
"$SDK/scripts/feeds" update hiawan >/dev/null
"$SDK/scripts/feeds" install -p hiawan hiawan >/dev/null
[ -e "$SDK/package/feeds/hiawan/hiawan" ] || fail "feed hiawan не установлен в SDK"
if [ ! -f "$SDK/.config" ]; then
    make -C "$SDK" defconfig >/dev/null
fi

if [ -n "$RUST_TARGET" ]; then
    make -C "$SDK" package/feeds/hiawan/hiawan/compile -j"$JOBS"
    find "$SDK/bin" -type f \( -name 'hiawan*.apk' -o -name 'hiawan*.ipk' \) \
        -exec cp {} "$OUT/" \;
    [ "$(find "$OUT" -maxdepth 1 -type f \( -name 'hiawan*.apk' -o -name 'hiawan*.ipk' \) | wc -l)" -gt 0 ] ||
        fail "SDK не произвёл hiawan-пакеты"
fi

# SDK содержит подготовленные заголовки ядра: собираем hiawan.ko напрямую,
# не через target/linux (в SDK такого target нет). CROSS/ARCH задаёт матрица.
[ -n "$CROSS" ] || fail "нужен HIAWAN_CI_CROSS"
[ -n "$LINUX_ARCH" ] || fail "нужен HIAWAN_CI_LINUX_ARCH (arm64/mips/x86_64)"
KDIR=$(find "$SDK/build_dir" -maxdepth 4 -type d -path '*/linux-*/linux-*' | head -n 1)
[ -n "$KDIR" ] && [ -f "$KDIR/Makefile" ] || fail "не найдены заголовки ядра SDK"
TC=$(find "$SDK/staging_dir" -maxdepth 1 -type d -name 'toolchain-*' | head -n 1)
[ -n "$TC" ] || fail "не найден toolchain SDK"
# PATH меняем только для kbuild: SDK/staging_dir/host/bin содержит stub'ы,
# которые затеняют системные realpath/gzip/file при сборке пакетов.
PATH="$TC/bin:$PATH" STAGING_DIR="$SDK/staging_dir" \
    make -C "$KDIR" M="$REPO/kmod" ARCH="$LINUX_ARCH" \
    CROSS_COMPILE="$CROSS" EXTRA_CFLAGS="-Wall -Wextra -Werror" modules
[ -f "$REPO/kmod/hiawan.ko" ] || fail "kmod/hiawan.ko не собран"
cp "$REPO/kmod/hiawan.ko" "$OUT/hiawan-$(printf '%s' "$CROSS" | cut -d- -f1).ko"

(cd "$OUT" && sha256sum * >SHA256SUMS)
COUNT=$(find "$OUT" -maxdepth 1 -type f ! -name SHA256SUMS | wc -l)
printf '{"arch":"%s","rust_target":"%s","userspace":%s,"artifacts":%s,"out":"%s"}\n' \
    "$ARCH" "${RUST_TARGET:-none}" "$([ -n "$RUST_TARGET" ] && echo true || echo false)" \
    "$COUNT" "$OUT"
echo "OK: CI-сборка $ARCH завершена, артефактов=$COUNT" >&2
