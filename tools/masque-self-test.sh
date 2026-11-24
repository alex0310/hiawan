#!/bin/sh
# §24: живой self-test стека MASQUE без Cloudflare и CAP_NET_ADMIN.
# Поднимает QUIC/TLS-сервер на loopback, проверяет SPKI-pin, HTTP/3
# Extended CONNECT и ICMP-эхо датаграммой CONNECT-IP.
set -eu
BIN="${HIAWAN_MASQUE_BIN:-target/debug/hiawan-masque}"
if [ ! -x "$BIN" ]; then
    echo "FAIL: $BIN не собран (cargo build -p hiawan-masque)"
    exit 1
fi
OUT=$("$BIN" self-test)
printf '%s\n' "$OUT"
case "$OUT" in
    *'"probe_ok":true'*) echo "OK: MASQUE self-test: полный стек на loopback" ;;
    *) echo "FAIL: probe_ok=false"; exit 1 ;;
esac
