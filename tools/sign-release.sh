#!/bin/sh
# Офлайн-подпись релиза: ДВА раздельных ключа (§8 ТЗ).
#
#   HIAWAN_PLUGIN_SIGN_KEY=/keys/plugins.seed      # ключ артефактов (вшит в steerd)
#   HIAWAN_RELEASE_SIGN_KEY=/keys/release.seed     # ключ релиза (SHA256SUMS.minisig)
#   HIAWAN_SRC=/home/vasek/hiawan TARGET=aarch64-unknown-linux-musl \
#   ARCH=aarch64_cortex-a53 OUT=/tmp/opencode/hiawan-release-index \
#   sh tools/sign-release.sh
#
# SIGN_SEED сохраняется как алиас HIAWAN_PLUGIN_SIGN_KEY для старых вызовов.
# SIGN_BIN нужен, если подписчик собран под хост, отличный от артефактов.
# Приватные seed-файлы: строго 0600, вне git, никогда не печатаются.
set -eu

HIAWAN_SRC=${HIAWAN_SRC:-/home/vasek/hiawan}
TARGET=${TARGET:-aarch64-unknown-linux-musl}
ARCH=${ARCH:-aarch64_cortex-a53}
MIN_VER=${MIN_VER:-0.1.0}
SIGN_FILES=${SIGN_FILES:-1}
# Необязательный каталог с подписанными .hplugin-бандлами.
BUNDLE_DIR=${BUNDLE_DIR:-}
OUT=${OUT:-/tmp/opencode/hiawan-release-index}
PLUGIN_KEY=${HIAWAN_PLUGIN_SIGN_KEY:-${SIGN_SEED:-}}
RELEASE_KEY=${HIAWAN_RELEASE_SIGN_KEY:-}

BIN="$HIAWAN_SRC/target/$TARGET/release"
SIGN=${SIGN_BIN:-$BIN/hiawan-sign}

fail() { echo "FAIL: $*" >&2; exit 1; }
check_seed() {
    [ -n "$2" ] || fail "$1 не задан (HIAWAN_PLUGIN_SIGN_KEY / HIAWAN_RELEASE_SIGN_KEY)"
    [ -f "$2" ] || fail "нет файла $1: $2"
    [ "$(stat -c '%a' "$2" 2>/dev/null || echo 000)" = "600" ] || fail "$1 должен быть 0600: $2"
}
[ -x "$SIGN" ] || fail "нет $SIGN (соберите hiawan-sign: SIGN_BIN=... для хоста)"
check_seed "HIAWAN_PLUGIN_SIGN_KEY" "$PLUGIN_KEY"
check_seed "HIAWAN_RELEASE_SIGN_KEY" "$RELEASE_KEY"

. "$HIAWAN_SRC/tools/repro-env.sh"
rm -rf "$OUT"
mkdir -p "$OUT/plugin-stage" "$OUT/keys"

for plugin in dnsd fptn box awg; do
    [ -f "$BIN/plugin-$plugin" ] || fail "нет $BIN/plugin-$plugin"
    cp "$BIN/plugin-$plugin" "$OUT/plugin-stage/plugin-$plugin"
    manifest="$HIAWAN_SRC/plugins/plugin-$plugin/plugin.json"
    [ -f "$manifest" ] || manifest="$HIAWAN_SRC/plugins/awg/plugin.json"
    [ -f "$manifest" ] || fail "нет plugin.json для $plugin"
    cp "$manifest" "$OUT/plugin-stage/plugin-$plugin.json"
done

# 1. Ключ артефактов: каталог, бинарники и манифесты.
set -- index \
    --seed "$PLUGIN_KEY" \
    --plugin-dir "$OUT/plugin-stage" \
    --arch "$ARCH" \
    --index "$OUT/index.json" \
    --timestamp "$SOURCE_DATE_EPOCH" \
    --min-ver "$MIN_VER"
if [ "$SIGN_FILES" = "1" ]; then
    set -- "$@" --sign-files
fi
if [ -n "$BUNDLE_DIR" ]; then
    set -- "$@" --bundle-dir "$BUNDLE_DIR"
fi
"$SIGN" "$@"
"$SIGN" pubkey --seed "$PLUGIN_KEY" --out "$OUT/keys/plugins.pub"
for kind in index protocols; do
    cp "$OUT/keys/plugins.pub" "$OUT/keys/$kind.pub"
done

# Подписи файлов должны попасть и в каталог сборки: build-apks.sh/build-ipks.sh
# копируют *.minisig из BIN рядом с бинарником.
if [ "$SIGN_FILES" = "1" ]; then
    for plugin in dnsd fptn box awg; do
        cp "$OUT/plugin-stage/plugin-$plugin.minisig" "$BIN/"
        cp "$OUT/plugin-stage/plugin-$plugin.json.minisig" "$BIN/"
        if [ -f "$OUT/plugin-stage/plugin-$plugin.hplugin" ]; then
            cp "$OUT/plugin-stage/plugin-$plugin.hplugin" "$BIN/"
            cp "$OUT/plugin-stage/plugin-$plugin.hplugin.minisig" "$BIN/"
        fi
    done
fi

# 2. Проверка тем же инструментом до упаковки: подпись/хэш/arch обязаны сойтись.
"$SIGN" verify \
    --index "$OUT/index.json" \
    --plugin-dir "$OUT/plugin-stage" \
    --arch "$ARCH" \
    --pubkey "$OUT/keys/plugins.pub"

# 3. Ключ релиза: SHA256SUMS + SHA256SUMS.minisig (только CI/установщик).
set -- release \
    --seed "$RELEASE_KEY" \
    --sums "$OUT/SHA256SUMS" \
    --pubkey "$OUT/keys/release.pub" \
    --timestamp "$SOURCE_DATE_EPOCH"
for f in "$OUT/index.json" "$OUT/index.json.sig" "$OUT/keys/plugins.pub"; do
    set -- "$@" --file "$f"
done
for plugin in dnsd fptn box awg; do
    set -- "$@" --file "$OUT/plugin-stage/plugin-$plugin"
    set -- "$@" --file "$OUT/plugin-stage/plugin-$plugin.json"
done
"$SIGN" "$@"

echo "OK: $OUT (index.json(.sig), keys/plugins.pub, keys/release.pub, SHA256SUMS(.minisig))"
