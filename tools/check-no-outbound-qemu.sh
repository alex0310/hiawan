#!/bin/sh
# §2.6/§14: честный QEMU-гейт отсутствия исходящих соединений для early-exit
# smoke демона, fail-closed плагинов и офлайн-команд ctl/masque.
#
# ВАЖНО: это НЕ проверка живого демона — он обязан открывать AF_NETLINK,
# UDS /run/hiawan/* и loopback TCP :9842. Здесь проверяется только путь до
# инициализации сокетов: `option enabled '0'` у steerd и отсутствие env у
# плагинов. Живые WARP/MASQUE/fptn легально выходят в сеть и в гейт не входят.
#
# Самотест: `hiawan-ctl tunnel status` обязательно должен показать
# socket(PF_UNIX)+connect(); если QEMU_STRACE этого не ловит, гейт — FAIL.
#
#   HIAWAN_QEMU_AARCH64=/path/qemu-aarch64 HIAWAN_ZIG=/path/zig \
#     ./tools/check-no-outbound-qemu.sh
set -eu
cd "$(dirname "$0")/.."
REPO=$(pwd)

fail() { echo "FAIL: $*" >&2; exit 1; }

TARGET=aarch64-unknown-linux-musl
QEMU=${HIAWAN_QEMU_AARCH64:-}
[ -n "$QEMU" ] || QEMU=$(command -v qemu-aarch64-static 2>/dev/null || command -v qemu-aarch64 2>/dev/null || true)
[ -n "$QEMU" ] && [ -x "$QEMU" ] || fail "qemu-aarch64 не найден (HIAWAN_QEMU_AARCH64=...)"
ZIG=${HIAWAN_ZIG:-}
[ -n "$ZIG" ] || ZIG=$(command -v zig 2>/dev/null || true)
[ -n "$ZIG" ] && [ -x "$ZIG" ] || fail "zig не найден (HIAWAN_ZIG=...)"
command -v cargo-zigbuild >/dev/null 2>&1 || fail "cargo-zigbuild не найден"
command -v rustup >/dev/null 2>&1 || fail "rustup не найден"
rustup target list --installed | grep -qx "$TARGET" || rustup target add "$TARGET" >/dev/null

PATH="$(dirname "$ZIG"):$PATH"
export PATH
RUSTFLAGS="-D warnings" cargo zigbuild --target "$TARGET" --bins \
    -p hiawan-steerd -p hiawan-ctl -p hiawan-masque \
    -p hiawan-plugin-dnsd -p hiawan-plugin-fptn -p hiawan-plugin-awg >/dev/null

BIN_DIR="$REPO/target/$TARGET/debug"
for b in hiawan-steerd hiawan-ctl hiawan-masque plugin-dnsd plugin-fptn plugin-awg; do
    [ -x "$BIN_DIR/$b" ] || fail "нет бинарника $b в $BIN_DIR"
done

LOGDIR="$REPO/emu/artifacts/no-outbound-qemu"
mkdir -p "$LOGDIR"
rm -f "$LOGDIR"/*.out "$LOGDIR"/*.trace

# strace/qemu-user трассирует гостевые syscall'ы только при QEMU_STRACE=1.
# Обычный `strace qemu-aarch64 ...` видит host-процесс и ничего не доказывает.
env -i PATH=/usr/bin:/bin QEMU_STRACE=1 \
    "$QEMU" "$BIN_DIR/hiawan-ctl" tunnel status \
    >"$LOGDIR/selftest.out" 2>"$LOGDIR/selftest.trace" || true
if ! grep -q 'socket(PF_UNIX' "$LOGDIR/selftest.trace" ||
   ! grep -q 'connect(' "$LOGDIR/selftest.trace"; then
    fail "QEMU_STRACE не ловит socket()/connect() — трассировка недостоверна"
fi

run_case() {
    name=$1 expected_rc=$2 expect_text=$3
    shift 3
    rc=0
    env -i PATH=/usr/bin:/bin QEMU_STRACE=1 "$@" \
        >"$LOGDIR/$name.out" 2>"$LOGDIR/$name.trace" || rc=$?
    [ "$rc" -eq "$expected_rc" ] ||
        fail "$name: rc=$rc, ожидался $expected_rc"
    if [ -n "$expect_text" ]; then
        grep -qF "$expect_text" "$LOGDIR/$name.trace" ||
            fail "$name: в трассировке нет '$expect_text'"
    fi
    net=$(grep -E '(socket|connect|accept4?|sendto|recvfrom|sendmsg|recvmsg)\(' \
        "$LOGDIR/$name.trace" || true)
    [ -z "$net" ] || fail "$name: сетевые syscalls: $(printf '%s\n' "$net" | head -n 3)"
    echo "OK   $name: rc=$rc, 0 network syscalls" >&2
}

run_case steerd_disabled 0 'disabled in' \
    "$QEMU" "$BIN_DIR/hiawan-steerd" /dev/stdin <<'EOF'
option enabled '0'
EOF
run_case plugin_dnsd_no_env 1 'missing env' \
    "$QEMU" "$BIN_DIR/plugin-dnsd"
run_case plugin_fptn_no_env 1 'missing env' \
    "$QEMU" "$BIN_DIR/plugin-fptn"
run_case plugin_awg_no_env 1 'missing env' \
    "$QEMU" "$BIN_DIR/plugin-awg"
run_case masque_help 0 '' \
    "$QEMU" "$BIN_DIR/hiawan-masque" --help
run_case masque_no_config 2 '' \
    "$QEMU" "$BIN_DIR/hiawan-masque" probe --config /definitely/no/such.json
run_case ctl_version 0 '' \
    "$QEMU" "$BIN_DIR/hiawan-ctl" version
run_case ctl_spec_schema 0 '' \
    "$QEMU" "$BIN_DIR/hiawan-ctl" spec-schema
run_case ctl_emit_nft 0 '' \
    "$QEMU" "$BIN_DIR/hiawan-ctl" emit-nft
run_case ctl_emu_list 0 '' \
    "$QEMU" "$BIN_DIR/hiawan-ctl" emu list

printf '{"check":"no-outbound-qemu","target":"%s","backend":"qemu-user","cases":10,"network_syscalls":0,"ok":true,"log_path":"%s"}\n' \
    "$TARGET" "$LOGDIR"
echo "OK: 10 early-exit/офлайн-кейсов в QEMU без сетевых syscalls (не живой демон)" >&2
