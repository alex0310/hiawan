#!/bin/sh
# §8/§13: офлайн dry-run готовности к hardened-профилю. Ничего не включает
# и не меняет; секреты не печатаются (только факт заданности и режим 0600).
#
#   sh tools/check-hardened-readiness.sh
#   HIAWAN_PLUGIN_SIGN_KEY=... HIAWAN_RELEASE_SIGN_KEY=... \
#   INDEX_DIR=/etc/hiawan sh tools/check-hardened-readiness.sh
set -u
cd "$(dirname "$0")/.."

CONFIG=feeds/hiawan/hiawan/files/hiawan.config
REASONS=''
ready=1

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

add_reason() {
    REASONS="$REASONS$(json_escape "$1")\n"
    ready=0
}

flag() {
    sed -n "s/^[[:space:]]*option $1 '\\([^']*\\)'.*/\\1/p" "$CONFIG" | head -n 1
}

require_index=$(flag require_index_signatures)
require_manifest=$(flag require_manifest_signatures)
isolation=$(flag plugin_isolation)
allow_unsigned=$(flag allow_unsigned_plugins)

[ "$require_index" = 0 ] || add_reason "require_index_signatures уже не 0: проверьте профиль вручную"
[ "$require_manifest" = 0 ] || add_reason "require_manifest_signatures уже не 0: проверьте профиль вручную"
[ "$isolation" = 0 ] || add_reason "plugin_isolation уже не 0: проверьте профиль вручную"
[ "$allow_unsigned" = 1 ] || add_reason "allow_unsigned_plugins !== 1 в shipped-профиле"

# Вшитый dev-ключ артефактов: до замены на ключ заказчика подписи обязательными быть не могут.
if grep -q '0x6e, 0xa9, 0xf6, 0xa4' crates/hiawan-steerd/src/keys.rs; then
    add_reason 'plugins.pub вшит как dev-ключ; нужен ключ заказчика'
fi

if [ -z "${HIAWAN_PLUGIN_SIGN_KEY:-}" ]; then
    add_reason 'HIAWAN_PLUGIN_SIGN_KEY не задан'
elif [ ! -f "$HIAWAN_PLUGIN_SIGN_KEY" ]; then
    add_reason 'HIAWAN_PLUGIN_SIGN_KEY указывает на несуществующий файл'
elif [ "$(stat -c '%a' "$HIAWAN_PLUGIN_SIGN_KEY" 2>/dev/null || echo 000)" != 600 ]; then
    add_reason 'plugins seed должен быть 0600'
fi

if [ -z "${HIAWAN_RELEASE_SIGN_KEY:-}" ]; then
    add_reason 'HIAWAN_RELEASE_SIGN_KEY не задан'
elif [ ! -f "$HIAWAN_RELEASE_SIGN_KEY" ]; then
    add_reason 'HIAWAN_RELEASE_SIGN_KEY указывает на несуществующий файл'
elif [ "$(stat -c '%a' "$HIAWAN_RELEASE_SIGN_KEY" 2>/dev/null || echo 000)" != 600 ]; then
    add_reason 'release seed должен быть 0600'
fi

if [ -n "${INDEX_DIR:-}" ] && [ -f "$INDEX_DIR/index.json" ] && [ -f "$INDEX_DIR/index.json.sig" ]; then
    [ -f "$INDEX_DIR/keys/plugins.pub" ] || add_reason 'нет keys/plugins.pub в INDEX_DIR'
else
    add_reason 'нет подписанного index.json(.sig) в INDEX_DIR'
fi

REASONS_JSON=$(printf '%b' "$REASONS" | sed '/^$/d' | paste -sd, - 2>/dev/null || true)
printf '{"check":"hardened-readiness","ready":%s,"shipped_flags":{"require_index_signatures":%s,"require_manifest_signatures":%s,"plugin_isolation":%s,"allow_unsigned_plugins":%s},"reasons":[%s]}\n' \
    "$ready" "$require_index" "$require_manifest" "$isolation" "$allow_unsigned" "$REASONS_JSON"
if [ "$ready" = 1 ]; then
    echo "OK: hardened-профиль готов к включению (проверьте ещё раз на устройстве)" >&2
else
    echo "WARN: hardened-режим НЕ готов; shipped-флаги оставлены по умолчанию" >&2
fi
