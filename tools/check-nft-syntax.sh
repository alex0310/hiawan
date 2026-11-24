#!/bin/sh
# §19: проверка синтаксиса ruleset через `nft -c -f`.
#
# В непривилегированном окружении (WSL/QEMU без CAP_NET_ADMIN) nft после
# успешных стадий parser+eval падает на инициализации netlink-кэша:
#   "netlink: Error: cache initialization failed: Operation not permitted"
# Это НЕ синтаксическая ошибка и НЕ повод ослаблять проверку: любая другая
# "Error:" (в т.ч. syntax error) считается провалом. Инструмент дополнительно
# проверяет сам себя на заведомо битом файле.
set -eu
cd "$(dirname "$0")/.."

NFT="${HIAWAN_NFT:-}"
[ -n "$NFT" ] || NFT=$(command -v nft || true)
[ -n "$NFT" ] && [ -x "$NFT" ] || {
    echo "FAIL: nft не найден (HIAWAN_NFT=/path/to/nft $0)"
    echo "      §18/§19: проверка НЕ пройдена, а не skipped/OK."
    exit 1
}

FILE="etc/nftables.d/hiawan.nft"
FEED_FILE="feeds/hiawan/hiawan/files/hiawan.nft"
# BusyBox mktemp не создаёт каталог: берём существующий TMPDIR или /tmp.
TMPD="${TMPDIR:-/tmp/opencode}"
[ -d "$TMPD" ] || TMPD=/tmp
OUT=$(mktemp "$TMPD/hiawan-nft.XXXXXX")
trap 'rm -f "$OUT" "$OUT.broken"' EXIT

# Feed-пакет ставит свою копию ruleset в /usr/share/hiawan/nftables.d/.
# Оба файла помечены «rendered from hiawan-ctl emit-nft», поэтому обязаны
# быть байт-в-байт одинаковыми: рассинхрон = на устройство уедет старая
# bit-map/устаревший синтаксис (mixed-register RHS → EOPNOTSUPP на 6.12).
if [ -f "$FEED_FILE" ] && ! cmp -s "$FILE" "$FEED_FILE"; then
    echo "FAIL: $FEED_FILE рассинхронизирован с $FILE"
    echo "      Синхронизируйте: cp $FILE $FEED_FILE"
    exit 1
fi

# shellcheck disable=SC2086
"$NFT" -c -f "$FILE" >"$OUT" 2>&1 || true

if grep -v "netlink: Error: cache initialization failed: Operation not permitted" "$OUT" | grep -q "Error:"; then
    echo "FAIL: синтаксическая/семантическая ошибка в $FILE:"
    cat "$OUT"
    exit 1
fi

# Самопроверка: битый ruleset обязан быть отклонён именно на стадии parser.
cp "$FILE" "$OUT.broken"
printf 'this is not valid nft syntax\n' >> "$OUT.broken"
if ! "$NFT" -c -f "$OUT.broken" 2>&1 | grep -q "Error: syntax error"; then
    echo "FAIL: nft не обнаружил заведомо битый синтаксис — проверка недостоверна"
    exit 1
fi

if grep -q "cache initialization failed" "$OUT"; then
    echo "OK: parser+eval пройдены; netlink-кэш недоступен без CAP_NET_ADMIN (ожидаемо в эмуляторе)"
else
    echo "OK: $FILE — полная проверка nft -c -f пройдена"
fi
