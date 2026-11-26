#!/bin/sh
# §14/§2.6: честная strace-проверка отсутствия исходящих соединений.
#
# Сейчас проверяются только офлайн-команды `hiawan-ctl` (version, spec-schema,
# emit-nft, emu list): они не должны делать ни одного socket()/connect().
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
BIN="$REPO/target/debug/hiawan-ctl"
[ -x "$BIN" ] || fail "не собран $BIN"

LOG="$REPO/emu/artifacts/strace-no-outbound.log"
LOGDIR="$REPO/emu/artifacts/strace-no-outbound"
mkdir -p "$LOGDIR"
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
cat "$LOGDIR"/*.log >"$LOG"

# Запрещаем любые сетевые syscalls, а не только inet/UNIX: AF_NETLINK и
# прочие family тоже означали бы исходящее соединение.
if grep -qE '(socket|connect|accept4?|sendto|recvfrom|sendmsg|recvmsg)\(' "$LOG"; then
    fail "обнаружены сетевые syscalls в офлайн-командах: $(grep -E '(socket|connect|accept4?|sendto|recvfrom|sendmsg|recvmsg)\(' "$LOG" | head -n 3)"
fi

printf '{"check":"no-outbound","commands":4,"network_syscalls":0,"ok":true,"log_path":"emu/artifacts/strace-no-outbound.log"}\n'
echo "OK: 4 офлайн-команды hiawan-ctl без socket()/connect()" >&2
