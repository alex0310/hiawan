#!/bin/sh
# Разрешение ключей подписи для скриптов упаковки (§8 ТЗ).
# Два независимых ключа:
#   HIAWAN_PLUGIN_SIGN_KEY — ключ артефактов (вшит в hiawan-steerd);
#   HIAWAN_RELEASE_SIGN_KEY — ключ релиза (SHA256SUMS.minisig).
# Если ключи не заданы, создаются эфемерные пары в /tmp и выполняется тест
# подписи/проверки; shipped-конфиг при этом честно остаётся с allow_unsigned=1.
# Секреты не выводятся в stdout/stderr.

HIAWAN_SRC=${HIAWAN_SRC:-/home/vasek/hiawan}
SIGN_BIN=${SIGN_BIN:-$HIAWAN_SRC/target/release/hiawan-sign}
PLUGIN_SIGN_KEY=${HIAWAN_PLUGIN_SIGN_KEY:-}
RELEASE_SIGN_KEY=${HIAWAN_RELEASE_SIGN_KEY:-}
EPHEMERAL_KEYS=0
SIGNING_TEST_OK=0
SIGNED_INDEX_DIR=

if [ -z "$PLUGIN_SIGN_KEY" ] || [ -z "$RELEASE_SIGN_KEY" ]; then
    EPHEMERAL_KEYS=1
    echo "WARN: ключи подписи не заданы полностью; генерирую эфемерные пары в /tmp и запускаю тест подписи" >&2
    echo "WARN: shipped-конфиг остаётся allow_unsigned_plugins='1' (подпись не является обязательной)" >&2
    if [ -x "$SIGN_BIN" ]; then
        KEYS_TMP=${TMPDIR:-/tmp}/hiawan-ephemeral-keys-$$
        mkdir -p "$KEYS_TMP/plugin" "$KEYS_TMP/release"
        "$SIGN_BIN" keygen --out-dir "$KEYS_TMP/plugin" >/dev/null
        "$SIGN_BIN" keygen --out-dir "$KEYS_TMP/release" >/dev/null
        [ -n "$PLUGIN_SIGN_KEY" ] || PLUGIN_SIGN_KEY="$KEYS_TMP/plugin/index.seed"
        [ -n "$RELEASE_SIGN_KEY" ] || RELEASE_SIGN_KEY="$KEYS_TMP/release/index.seed"
        printf 'hiawan signature self-test\n' >"$KEYS_TMP/payload"
        if "$SIGN_BIN" release --seed "$RELEASE_SIGN_KEY" \
                --sums "$KEYS_TMP/SHA256SUMS" --file "$KEYS_TMP/payload" \
                --pubkey "$KEYS_TMP/release.key" >/dev/null &&
           "$SIGN_BIN" verify-release --sums "$KEYS_TMP/SHA256SUMS" \
                --pubkey "$KEYS_TMP/release.key" >/dev/null; then
            SIGNING_TEST_OK=1
            echo "OK: ephemeral signature self-test passed (ключи в $KEYS_TMP, не в пакете)" >&2
        else
            echo "WARN: ephemeral signature self-test FAIL" >&2
        fi
    else
        echo "WARN: нет $SIGN_BIN; эфемерные ключи не созданы, тест подписи не запущен" >&2
    fi
else
    for key in "$PLUGIN_SIGN_KEY" "$RELEASE_SIGN_KEY"; do
        [ -f "$key" ] || { echo "FAIL: нет файла ключа $key" >&2; exit 1; }
        [ "$(stat -c '%a' "$key" 2>/dev/null || echo 000)" = "600" ] || {
            echo "FAIL: seed должен быть 0600: $key" >&2; exit 1;
        }
    done
fi

# Подписанный каталог собираем только при реальных ключах: эфемерный plugins.key
# не совпадёт со вшитым в демона ключом и ломает проверку на устройстве.
make_signed_index() {
    dest=$1
    [ "$EPHEMERAL_KEYS" = "0" ] || return 0
    [ -x "$SIGN_BIN" ] || return 0
    HIAWAN_SRC="$HIAWAN_SRC" TARGET="$TARGET" ARCH="$ARCH" OUT="$dest" \
        SIGN_BIN="$SIGN_BIN" HIAWAN_PLUGIN_SIGN_KEY="$PLUGIN_SIGN_KEY" \
        HIAWAN_RELEASE_SIGN_KEY="$RELEASE_SIGN_KEY" \
        sh "$HIAWAN_SRC/tools/sign-release.sh" >/dev/null
    SIGNED_INDEX_DIR=$dest
}

# Подпись SHA256SUMS ключом релиза (только реальный ключ попадает в пакет).
sign_release_sums() {
    out=$1
    pattern=${2:-*.apk}
    [ "$EPHEMERAL_KEYS" = "0" ] || return 0
    [ -x "$SIGN_BIN" ] || return 0
    set -- release --seed "$RELEASE_SIGN_KEY" --sums "$out/SHA256SUMS" \
        --pubkey "$out/release.pub"
    for f in "$out"/$pattern; do
        [ -f "$f" ] && set -- "$@" --file "$f"
    done
    "$SIGN_BIN" "$@" >/dev/null
    "$SIGN_BIN" verify-release --sums "$out/SHA256SUMS" --pubkey "$out/release.pub" >/dev/null
    echo "OK: SHA256SUMS(.minisig) подписан ключом релиза" >&2
}
