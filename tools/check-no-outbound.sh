#!/bin/sh
# §14/§2.6: честная strace-проверка отсутствия исходящих соединений.
#
# Проверяются офлайн-команды `hiawan-ctl` (version, spec-schema, emit-nft,
# emu list) и sans-I/O команды `hiawan-steerd --version/--offline-help`:
# они не должны делать ни одного socket()/connect().
# WARP/MASQUE намеренно используют внешний curl и в этот гейт не входят —
# это расходование с ТЗ §2.6/§10.2, зафиксировано в docs/threat-model.md.
# Полная проверка демона/плагинов в QEMU — отдельная задача.
#
#   HIAWAN_STRACE=/path/to/strace sh tools/check-no-outbound.sh
#
# При отсутствии strace скрипт возвращает FAIL, а не «пропущено».
set -eu
cd "$(dirname "$0")/.."
REPO=$(pwd)

fail() { echo "FAIL: $*" >&2; exit 1; }

STRACE=${HIAWAN_STRACE:-}
[ -n "$STRACE" ] || STRACE=$(command -v strace 2>/dev/null || true)
[ -n "$STRACE" ] && [ -x "$STRACE" ] || fail "strace не найден (HIAWAN_STRACE=...)"

command -v cargo >/dev/null 2>&1 || fail "cargo не найден"
cargo build -q -p hiawan-ctl --bin hiawan-ctl
cargo build -q -p hiawan-steerd --bin hiawan-steerd
BIN="$REPO/target/debug/hiawan-ctl"
STEERD="$REPO/target/debug/hiawan-steerd"
[ -x "$BIN" ] || fail "не собран $BIN"
[ -x "$STEERD" ] || fail "не собран $STEERD"

LOG="$REPO/emu/artifacts/strace-no-outbound.log"
LOGDIR="$REPO/emu/artifacts/strace-no-outbound"
mkdir -p "$LOGDIR"
rm -f "$LOGDIR"/*.log
: >"$LOG"

n=0
for cmd in version spec-schema emit-nft "emu list"; do
    n=$((n + 1))
    # strace -o перезаписывает файл: каждой команде нужен свой лог,
    # иначе проверяется только последняя из них.
    # shellcheck disable=SC2086
    "$STRACE" -f -e trace=network -o "$LOGDIR/$n.log" "$BIN" $cmd >/dev/null 2>&1 ||
        fail "команда '$cmd' завершилась ненулевым кодом"
    [ -s "$LOGDIR/$n.log" ] || fail "strace не записал лог для '$cmd'"
done
for cmd in --version --offline-help; do
    n=$((n + 1))
    "$STRACE" -f -e trace=network -o "$LOGDIR/$n.log" "$STEERD" "$cmd" >/dev/null 2>&1 ||
        fail "команда 'steerd $cmd' завершилась ненулевым кодом"
    [ -s "$LOGDIR/$n.log" ] || fail "strace не записал лог для 'steerd $cmd'"
done
cat "$LOGDIR"/*.log >"$LOG"

# Запрещаем любые сетевые syscalls, а не только inet/UNIX: AF_NETLINK и
# прочие family тоже означали бы исходящее соединение.
if grep -qE '(socket|connect|accept4?|sendto|recvfrom|sendmsg|recvmsg)\(' "$LOG"; then
    fail "обнаружены сетевые syscalls в офлайн-командах: $(grep -E '(socket|connect|accept4?|sendto|recvfrom|sendmsg|recvmsg)\(' "$LOG" | head -n 3)"
fi

printf '{"check":"no-outbound","commands":%d,"network_syscalls":0,"ok":true,"log_path":"emu/artifacts/strace-no-outbound.log"}\n' "$n"
echo "OK: $n офлайн-команд (hiawan-ctl + hiawan-steerd) без socket()/connect()" >&2
