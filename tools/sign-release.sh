#!/bin/sh
# Офлайн-подпись релизного каталога плагинов (§8/§12 ТЗ).
# Приватный seed НЕ лежит в репозитории: он передаётся через SIGN_SEED и
# обязан быть файлом 0600. Скрипт не делает сетевых запросов и не коммитит.
#
#   SIGN_SEED=/tmp/opencode/hiawan-keys/index.seed \
#     HIAWAN_SRC=/home/vasek/hiawan TARGET=aarch64-unknown-linux-musl \
#     ARCH=aarch64_cortex-a53 OUT=/tmp/opencode/hiawan-release-index \
#     sh tools/sign-release.sh
# SIGN_BIN нужен, если артефакты кросс-собраны и подписчик запускается на хосте
# другой архитектуры (например, aarch64-артефакты и x86_64-hiawan-sign).
set -eu

HIAWAN_SRC=${HIAWAN_SRC:-/home/vasek/hiawan}
TARGET=${TARGET:-aarch64-unknown-linux-musl}
ARCH=${ARCH:-aarch64_cortex-a53}
MIN_VER=${MIN_VER:-0.1.0}
SIGN_FILES=${SIGN_FILES:-1}
OUT=${OUT:-/tmp/opencode/hiawan-release-index}
SIGN_SEED=${SIGN_SEED:-}

BIN="$HIAWAN_SRC/target/$TARGET/release"
SIGN=${SIGN_BIN:-$BIN/hiawan-sign}

fail() { echo "FAIL: $*" >&2; exit 1; }
[ -x "$SIGN" ] || fail "нет $SIGN (соберите hiawan-sign: SIGN_BIN=... для хоста)"
[ -n "$SIGN_SEED" ] || fail "не задан SIGN_SEED: путь к файлу 0600 вне репозитория"
[ -f "$SIGN_SEED" ] || fail "нет файла seed $SIGN_SEED"
[ "$(stat -c '%a' "$SIGN_SEED" 2>/dev/null || echo 000)" = "600" ] || \
    fail "seed должен быть 0600: $SIGN_SEED"

. "$HIAWAN_SRC/tools/repro-env.sh"
rm -rf "$OUT"
mkdir -p "$OUT/plugin-stage" "$OUT/keys"

for plugin in dnsd fptn awg; do
    [ -f "$BIN/plugin-$plugin" ] || fail "нет $BIN/plugin-$plugin"
    cp "$BIN/plugin-$plugin" "$OUT/plugin-stage/plugin-$plugin"
    manifest="$HIAWAN_SRC/plugins/plugin-$plugin/plugin.json"
    [ -f "$manifest" ] || manifest="$HIAWAN_SRC/plugins/awg/plugin.json"
    [ -f "$manifest" ] || fail "нет plugin.json для $plugin"
    cp "$manifest" "$OUT/plugin-stage/plugin-$plugin.json"
done

set -- index \
    --seed "$SIGN_SEED" \
    --plugin-dir "$OUT/plugin-stage" \
    --arch "$ARCH" \
    --index "$OUT/index.json" \
    --timestamp "$SOURCE_DATE_EPOCH" \
    --min-ver "$MIN_VER"
if [ "$SIGN_FILES" = "1" ]; then
    set -- "$@" --sign-files
fi
"$SIGN" "$@"
"$SIGN" pubkey --seed "$SIGN_SEED" --out "$OUT/keys/index.pub"
# Проверка тем же инструментом до упаковки: подпись/хэш/arch обязаны сойтись.
"$SIGN" verify \
    --index "$OUT/index.json" \
    --plugin-dir "$OUT/plugin-stage" \
    --arch "$ARCH" \
    --pubkey "$OUT/keys/index.pub"
for kind in plugins protocols; do
    cp "$OUT/keys/index.pub" "$OUT/keys/$kind.pub"
done
echo "OK: $OUT (index.json, index.json.sig, keys/*.pub, подписанные .minisig)"
