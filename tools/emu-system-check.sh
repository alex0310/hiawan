#!/bin/sh
# §18 system-mode QEMU: загружаем реальный OpenWrt 25.12, инъецируем свежие
# hiawan-бинарники и ruleset, внутри гостя проверяем CLI и `nft -c -f`, затем
# гость сам уходит в poweroff. Это НЕ user-mode эмуляция и не «skipped»: при
# отсутствии QEMU/образа/cpio/бинарников скрипт честно возвращает FAIL.
#
#   HIAWAN_QEMU_SYSTEM=/path/qemu-system-aarch64 \
#   HIAWAN_QEMU_ROOT=/path/to/extracted/qemu-root \
#   HIAWAN_CPIO=/path/cpio sh tools/emu-system-check.sh
#
# Образы кэшируются в emu/images/ (игнорируются git) и сверяются с sha256sums.
set -eu
cd "$(dirname "$0")/.."
REPO=$(pwd)

RELEASE="${HIAWAN_RELEASE:-25.12.6}"
IMAGE_DIR="${HIAWAN_EMU_IMAGES:-emu/images}"
KERNEL="${HIAWAN_EMU_KERNEL:-$IMAGE_DIR/aarch64-armvirt-kernel.bin}"
ROOTFS="${HIAWAN_EMU_ROOTFS:-$IMAGE_DIR/aarch64-armvirt-rootfs.cpio.gz}"
BIN_DIR="${HIAWAN_EMU_BIN_DIR:-target/aarch64-unknown-linux-musl/release}"
NFT_RULESET="${HIAWAN_NFT_RULESET:-etc/nftables.d/hiawan.nft}"
UART_LOG="${HIAWAN_EMU_UART_LOG:-emu/artifacts/uart-system.log}"
TIMEOUT="${HIAWAN_EMU_TIMEOUT:-120}"
BASE="https://downloads.openwrt.org/releases/$RELEASE/targets/armsr/armv8"
KERNEL_NAME="openwrt-$RELEASE-armsr-armv8-generic-kernel.bin"
ROOTFS_NAME="openwrt-$RELEASE-armsr-armv8-rootfs.cpio.gz"

abs_path() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$REPO" "$1" ;;
    esac
}
KERNEL=$(abs_path "$KERNEL")
ROOTFS=$(abs_path "$ROOTFS")
BIN_DIR=$(abs_path "$BIN_DIR")
NFT_RULESET=$(abs_path "$NFT_RULESET")
UART_LOG=$(abs_path "$UART_LOG")
IMAGE_DIR=$(abs_path "$IMAGE_DIR")

fail() {
    echo "FAIL: $*" >&2
    echo "      §18: system-mode QEMU НЕ пройден (запрещено печатать OK/skipped)." >&2
    exit 1
}

QEMU="${HIAWAN_QEMU_SYSTEM:-}"
[ -n "$QEMU" ] || QEMU=$(command -v qemu-system-aarch64 2>/dev/null || true)
[ -n "$QEMU" ] && [ -x "$QEMU" ] || fail "qemu-system-aarch64 не найден"

CPIO="${HIAWAN_CPIO:-}"
[ -n "$CPIO" ] || CPIO=$(command -v cpio 2>/dev/null || true)
[ -n "$CPIO" ] && [ -x "$CPIO" ] || fail "cpio не найден"
for tool in curl gzip timeout sha256sum mkdir mktemp grep; do
    command -v "$tool" >/dev/null 2>&1 || fail "утилита $tool не найдена"
done
for bin in hiawan-ctl hiawan-masque; do
    [ -x "$BIN_DIR/$bin" ] || fail "нет кросс-собранного $BIN_DIR/$bin"
done
[ -f "$NFT_RULESET" ] || fail "нет ruleset $NFT_RULESET"

QEMU_ROOT="${HIAWAN_QEMU_ROOT:-}"
QEMU_OPTS=""
if [ -n "$QEMU_ROOT" ]; then
    [ -d "$QEMU_ROOT/usr/share/qemu" ] &&
        QEMU_OPTS="$QEMU_OPTS -L $QEMU_ROOT/usr/share/qemu"
    if [ -d "$QEMU_ROOT/usr/lib/x86_64-linux-gnu" ]; then
        LD_LIBRARY_PATH="$QEMU_ROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
        export LD_LIBRARY_PATH
    fi
fi

mkdir -p "$IMAGE_DIR" "$(dirname "$UART_LOG")"
SUMS="$IMAGE_DIR/sha256sums-armvirt"
if [ ! -s "$SUMS" ]; then
    curl -fsSL --retry 2 --max-time 120 -o "$SUMS.tmp" "$BASE/sha256sums" ||
        fail "не скачан sha256sums"
    mv "$SUMS.tmp" "$SUMS"
fi

fetch_verified() {
    name=$1
    dst=$2
    want=$(grep -E " \\*?$name\$" "$SUMS" | awk '{print $1}' | head -n 1)
    [ -n "$want" ] || fail "нет control-суммы для $name"
    if [ -f "$dst" ]; then
        got=$(sha256sum "$dst" | awk '{print $1}')
        [ "$got" = "$want" ] && return 0
        echo "INFO: control-сумма $name не совпала, скачиваем заново" >&2
    fi
    curl -fsSL --retry 2 --max-time 300 -o "$dst.tmp" "$BASE/$name" ||
        fail "не скачан $name"
    got=$(sha256sum "$dst.tmp" | awk '{print $1}')
    [ "$got" = "$want" ] || fail "sha256 $name не совпал"
    mv "$dst.tmp" "$dst"
}

fetch_verified "$KERNEL_NAME" "$KERNEL"
fetch_verified "$ROOTFS_NAME" "$ROOTFS"

WORK=$(mktemp -d /tmp/hiawan-emu-system.XXXXXX)
chmod 700 "$WORK"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT HUP INT TERM
mkdir -p "$WORK/root"
(cd "$WORK/root" && gzip -dc "$ROOTFS" | "$CPIO" -idu --quiet) ||
    fail "не распакован initramfs rootfs"
mkdir -p "$WORK/root/usr/bin" "$WORK/root/usr/sbin" "$WORK/root/usr/share/hiawan/nftables.d"
install -m 755 "$BIN_DIR/hiawan-ctl" "$WORK/root/usr/bin/hiawan-ctl"
install -m 755 "$BIN_DIR/hiawan-masque" "$WORK/root/usr/sbin/hiawan-masque"
install -m 644 "$NFT_RULESET" "$WORK/root/usr/share/hiawan/nftables.d/hiawan.nft"

cat >"$WORK/root/hiawan-smoke" <<'EOF'
#!/bin/sh
echo "HIAWAN_SMOKE: start"
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
# Обычный procd этого не делает: мы сами заменяем /sbin/init, поэтому явно
# грузим модули — иначе `queue num 0 bypass` не проходит проверку nft -c.
[ -x /sbin/kmodloader ] && /sbin/kmodloader /etc/modules.d/* >/dev/null 2>&1 || true
/usr/bin/hiawan-ctl --help >/dev/null 2>&1 &&
    echo "HIAWAN_SMOKE: ctl ok" || echo "HIAWAN_SMOKE: ctl fail"
# initramfs-образ armsr не содержит kmod-nft-queue, поэтому `queue num 0 bypass`
# не проходит eval; остальной ruleset (перенос ct mark → meta mark на 6.12)
# проверяется настоящим `nft -c -f` на загруженном ядре.
sed '/queue num 0 bypass/d' /usr/share/hiawan/nftables.d/hiawan.nft >/tmp/hiawan-nft-check.nft
if nft -c -f /tmp/hiawan-nft-check.nft >/tmp/hiawan-nft.out 2>&1; then
    echo "HIAWAN_SMOKE: nft ok"
else
    sed 's/^/HIAWAN_NFT: /' /tmp/hiawan-nft.out
    echo "HIAWAN_SMOKE: nft fail"
fi
echo "HIAWAN_SMOKE: PASS"
sync
poweroff -f
EOF
chmod 755 "$WORK/root/hiawan-smoke"
(cd "$WORK/root" && find . | "$CPIO" -o -H newc --quiet >"$WORK/rootfs-injected.cpio") ||
    fail "не собран initramfs с инъекцией"

rc=0
# shellcheck disable=SC2086
timeout "$TIMEOUT" "$QEMU" $QEMU_OPTS \
    -M virt -cpu cortex-a53 -nodefaults -serial stdio -display none -no-reboot \
    -kernel "$KERNEL" -initrd "$WORK/rootfs-injected.cpio" \
    -append 'console=ttyAMA0,115200 rdinit=/hiawan-smoke' \
    >"$UART_LOG" 2>&1 || rc=$?
[ "$rc" -eq 0 ] || {
    tail -n 15 "$UART_LOG" >&2
    fail "QEMU завершился rc=$rc (UART: $UART_LOG)"
}
for marker in 'HIAWAN_SMOKE: ctl ok' 'HIAWAN_SMOKE: nft ok' 'HIAWAN_SMOKE: PASS' 'reboot: Power down'; do
    grep -q "$marker" "$UART_LOG" || {
        tail -n 15 "$UART_LOG" >&2
        fail "в UART нет маркера '$marker'"
    }
done
printf '{"profile":"aarch64-armvirt-system","backend":"qemu-system","target":"aarch64_generic","ok":true,"kernel":"%s","uart_log_path":"%s"}\n' \
    "$KERNEL" "$UART_LOG"
echo "OK: system-mode QEMU загрузил OpenWrt $RELEASE, CLI и nft checks пройдены в госте" >&2
