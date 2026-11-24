#!/bin/sh
# Воспроизводимый живой E2E MASQUE: enroll → probe → TUN → /cdn-cgi/trace.
#
# Запуск на хосте/роутере с доступом в сеть (TUN-етап требует root):
#   HIAWAN_CTL=/usr/bin/hiawan-ctl HIAWAN_MASQUE=/usr/sbin/hiawan-masque \
#     sh tools/masque-e2e.sh
#   HIAWAN_SKIP_TUN=1 sh tools/masque-e2e.sh   # только enroll+probe, без root
#
# Секреты создаются в mktemp-каталоге 0700, не печатаются и удаляются в trap.
# Никаких изменений fw4/nft/ip rule: тест только поднимает TUN и адрес на нём.
set -eu

CTL=${HIAWAN_CTL:-hiawan-ctl}
MQ=${HIAWAN_MASQUE:-hiawan-masque}
TIMEOUT=${HIAWAN_TIMEOUT:-10}
DEV=${HIAWAN_MASQUE_DEV:-hiawan-masque0}
SKIP_TUN=${HIAWAN_SKIP_TUN:-0}

WORK=$(mktemp -d /tmp/hiawan-masque-e2e.XXXXXX)
chmod 700 "$WORK"
PID=

cleanup() {
    if [ -n "$PID" ]; then
        kill "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
    fi
    ip link del dev "$DEV" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

need() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "FAIL: не найдена утилита $1"
        exit 1
    }
}
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; exit 1; }

need "$CTL"
need "$MQ"
need curl

# Регистрация тестового устройства и включение MASQUE. Вывод команд содержит
# только пути файлов — токен/ключи не попадают в журнал.
"$CTL" warp register --profile "$WORK/warp.json" --apply >/dev/null
[ -s "$WORK/warp.json" ] || fail "WARP-профиль не создан"
"$CTL" warp masque register --profile "$WORK/warp.json" \
    --config "$WORK/warp-masque.json" --apply >/dev/null
[ -s "$WORK/warp-masque.json" ] || fail "MASQUE-профиль не создан"
[ -s "$WORK/masque.json" ] || fail "конфиг демона не создан"

# QUIC/TLS/SPKI/HTTP3 CONNECT-IP/ICMP-эхо. Без CAP_NET_ADMIN снимаем SO_MARK.
PROBE_ARGS="--config $WORK/masque.json --timeout $TIMEOUT"
if [ "$(id -u)" -ne 0 ]; then
    PROBE_ARGS="$PROBE_ARGS --fwmark 0"
fi
OUT=$("$MQ" probe $PROBE_ARGS 2>&1) || fail "probe: $OUT"
case "$OUT" in
    *'"probe_ok":true'*) pass "MASQUE probe: $OUT" ;;
    *) fail "probe: $OUT" ;;
esac

[ "$SKIP_TUN" = "1" ] && exit 0

[ "$(id -u)" -eq 0 ] || fail "TUN-етап требует root (или HIAWAN_SKIP_TUN=1)"
need ip
IPV4=$(sed -n 's/.*"ipv4"[[:space:]]*:[[:space:]]*"\([^"/]*\).*/\1/p' "$WORK/masque.json" | head -n 1)
[ -n "$IPV4" ] || fail "в конфиге нет ipv4"

"$MQ" run --config "$WORK/masque.json" >"$WORK/run.log" 2>&1 &
PID=$!
i=0
while [ "$i" -lt 40 ]; do
    ip link show dev "$DEV" >/dev/null 2>&1 && break
    i=$((i + 1))
    sleep 0.25
done
ip link show dev "$DEV" >/dev/null 2>&1 || {
    tail -n 3 "$WORK/run.log" >&2
    fail "TUN $DEV не появился"
}
ip address add "$IPV4/32" dev "$DEV"
ip link set mtu 1280 dev "$DEV" up

TRACE=$(curl --interface "$DEV" -k -sS --max-time 20 \
    --resolve one.one.one.one:443:1.1.1.1 \
    https://one.one.one.one/cdn-cgi/trace 2>&1) || fail "curl: $TRACE"
printf '%s\n' "$TRACE" | grep -E '^(ip|warp|loc)='
case "$TRACE" in
    *'warp=on'*) pass "данные идут через MASQUE-TUN (warp=on)" ;;
    *) fail "в trace нет warp=on" ;;
esac
