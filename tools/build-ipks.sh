#!/bin/sh
# Сборка userspace .ipk для OpenWrt 24.10/opkg из тех же статических musl-бинарников,
# что и .apk для 25.12. kmod-hiawan НЕ входит: он собран под ядро 6.12 и в 6.6
# несовместим. Пакеты собираются напрямую (debian-binary + data/control tar.gz),
# без `make package/...` и без root: uid/gid в архиве принудительно 0/0.
#
#   HIAWAN_SRC=/home/vasek/hiawan sh tools/build-ipks.sh
# INDEX_DIR — опционально: index.json(.sig) и keys/*.pub от tools/sign-release.sh.
#   Без него shipped-конфиг остаётся совместимым (require_index_signatures=0).
set -eu

HIAWAN_SRC=${HIAWAN_SRC:-/home/vasek/hiawan}
TARGET=${TARGET:-aarch64-unknown-linux-musl}
ARCH=${ARCH:-aarch64_cortex-a53}
VERSION=${VERSION:-0.1.0-r1}
WORK=${WORK:-/tmp/opencode/ipkbuild-24.10}
OUT=${OUT:-/tmp/opencode/ipks-24.10}

BIN="$HIAWAN_SRC/target/$TARGET/release"
FILES="$HIAWAN_SRC/feeds/hiawan/hiawan/files"

for d in "$BIN/hiawan-steerd" "$BIN/hiawan-ctl" "$BIN/hiawan-masque" \
         "$BIN/plugin-dnsd" "$BIN/plugin-fptn" "$BIN/fptn-tcp-probe" "$BIN/plugin-box" "$BIN/plugin-awg"; do
    [ -e "$d" ] || { echo "нет $d" >&2; exit 1; }
done
rm -rf "$WORK" "$OUT"
mkdir -p "$WORK" "$OUT"

. "$HIAWAN_SRC/tools/keys-env.sh"
if [ -z "${INDEX_DIR:-}" ]; then
    make_signed_index "$WORK/signed-index"
    if [ -n "$SIGNED_INDEX_DIR" ]; then
        INDEX_DIR=$SIGNED_INDEX_DIR
    fi
fi

. "$HIAWAN_SRC/tools/repro-env.sh"
MTIME="@$SOURCE_DATE_EPOCH"

mkpkg() {
    name=$1 desc=$2 depends=$3 extra=${4:-}
    dir="$WORK/$name"
    tmp="$WORK/pkg-$name"
    mkdir -p "$dir/CONTROL" "$tmp"
    cat >"$dir/CONTROL/control" <<EOF
Package: $name
Version: $VERSION
Depends: $depends
Architecture: $ARCH
Maintainer: hiawan
Source: feeds/hiawan/hiawan
License: GPL-3.0-only
Section: net
URL: https://github.com/alex0310/hiawan
Installed-Size: 0
Description: $desc
EOF
    cat >"$dir/CONTROL/postinst" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst $0 $@
EOF
    cat >"$dir/CONTROL/prerm" <<'EOF'
#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_prerm $0 $@
EOF
    [ -z "$extra" ] || printf '%s\n' "$extra" >>"$dir/CONTROL/postinst"
    chmod 0755 "$dir/CONTROL/postinst" "$dir/CONTROL/prerm"

    size=$(find "$dir" -path "$dir/CONTROL" -prune -o -type f -printf '%s\n' |
        awk '{s += $1} END {print s + 0}')
    sed -i "s/^Installed-Size: .*/Installed-Size: $size/" "$dir/CONTROL/control"

    tar --format=gnu --numeric-owner --sort=name --owner=0 --group=0 \
        --mtime="$MTIME" -C "$dir" --exclude=./CONTROL \
        -czf "$tmp/data.tar.gz" .
    tar --format=gnu --numeric-owner --sort=name --owner=0 --group=0 \
        --mtime="$MTIME" -C "$dir/CONTROL" -czf "$tmp/control.tar.gz" .
    printf '2.0\n' >"$tmp/debian-binary"
    tar --format=gnu --numeric-owner --sort=name --owner=0 --group=0 \
        --mtime="$MTIME" -C "$tmp" -czf "$OUT/${name}_${VERSION}_${ARCH}.ipk" \
        ./debian-binary ./data.tar.gz ./control.tar.gz
    echo "ipk: ${name}_${VERSION}_${ARCH}.ipk"
}

# hiawan-steerd: бинарник + init/hotplug/nft/спека (как в feeds Makefile).
D="$WORK/hiawan-steerd"
mkdir -p "$D/CONTROL" "$D/usr/sbin" "$D/etc/init.d" "$D/etc/hotplug.d/iface" \
         "$D/etc/config" "$D/etc/hiawan" "$D/run/hiawan" \
         "$D/usr/share/hiawan/nftables.d"
cp "$BIN/hiawan-steerd" "$D/usr/sbin/hiawan-steerd"
cp "$FILES/hiawan.init" "$D/etc/init.d/hiawan"
cp "$FILES/hiawan.hotplug" "$D/etc/hotplug.d/iface/95-hiawan"
cp "$FILES/hiawan.nft" "$D/usr/share/hiawan/nftables.d/hiawan.nft"
cp "$FILES/hiawan.config" "$D/etc/config/hiawan"
if [ "$EPHEMERAL_KEYS" = "1" ]; then
    sed -i "s/option allow_unsigned_plugins '0'/option allow_unsigned_plugins '1'/" \
        "$D/etc/config/hiawan"
fi
cp "$FILES/spec.json" "$D/etc/hiawan/spec.json"
if [ -n "${INDEX_DIR:-}" ] && [ -f "$INDEX_DIR/index.json" ] && [ -f "$INDEX_DIR/index.json.sig" ]; then
    mkdir -p "$D/etc/hiawan/keys/index" "$D/etc/hiawan/keys/plugins" "$D/etc/hiawan/keys/protocols"
    cp "$INDEX_DIR/index.json" "$D/etc/hiawan/index.json"
    cp "$INDEX_DIR/index.json.sig" "$D/etc/hiawan/index.json.sig"
    for key in index plugins protocols; do
        [ ! -f "$INDEX_DIR/keys/$key.pub" ] || cp "$INDEX_DIR/keys/$key.pub" "$D/etc/hiawan/keys/$key/$key.pub"
    done
    chmod 0644 "$D/etc/hiawan/index.json" "$D/etc/hiawan/index.json.sig"
    for key in index plugins protocols; do
        [ ! -f "$D/etc/hiawan/keys/$key/$key.pub" ] || chmod 0644 "$D/etc/hiawan/keys/$key/$key.pub"
    done
else
    echo "WARN: INDEX_DIR не задан; index.json(.sig) в ipk не включён (require_index_signatures=0)" >&2
fi
printf '/etc/config/hiawan\n/etc/hiawan/spec.json\n' >"$D/CONTROL/conffiles"
chmod 0755 "$D/etc/init.d/hiawan" "$D/etc/hotplug.d/iface/95-hiawan"
chmod 0600 "$D/etc/hiawan/spec.json"
mkpkg hiawan-steerd "Hiawan steerd daemon" \
    "hiawan-ctl hiawan-plugin-dnsd hiawan-plugin-fptn hiawan-plugin-awg ip-full kmod-nft-netdev kmod-nft-queue nftables" \
    '[ -n "${IPKG_INSTROOT}" ] || /etc/init.d/hiawan enable'

# hiawan-ctl: CLI и утилита установки (без секретов).
D="$WORK/hiawan-ctl"
mkdir -p "$D/usr/bin" "$D/usr/sbin"
cp "$BIN/hiawan-ctl" "$D/usr/bin/hiawan-ctl"
cp "$FILES/install.sh" "$D/usr/sbin/hiawan-install"
chmod 0755 "$D/usr/bin/hiawan-ctl" "$D/usr/sbin/hiawan-install"
mkpkg hiawan-ctl "Hiawan control CLI" \
    "ca-bundle hiawan-masque ip-full nftables"

# hiawan-masque: демон CONNECT-IP + init-скрипт. Секретный конфиг не в пакете.
D="$WORK/hiawan-masque"
mkdir -p "$D/usr/sbin" "$D/etc/init.d"
cp "$BIN/hiawan-masque" "$D/usr/sbin/hiawan-masque"
cp "$FILES/hiawan.masque.init" "$D/etc/init.d/hiawan-masque"
chmod 0755 "$D/usr/sbin/hiawan-masque" "$D/etc/init.d/hiawan-masque"
mkpkg hiawan-masque "Hiawan MASQUE tunnel" \
    "ip-full kmod-tun nftables"

# Плагины: бинарник + plugin.json (+ подписи, если есть).
for plugin in dnsd fptn box awg; do
    D="$WORK/hiawan-plugin-$plugin"
    mkdir -p "$D/usr/libexec/hiawan"
    src="$BIN/plugin-$plugin"
    cp "$src" "$D/usr/libexec/hiawan/plugin-$plugin"
    manifest_src="$HIAWAN_SRC/plugins/plugin-$plugin/plugin.json"
    [ -f "$manifest_src" ] || manifest_src="$HIAWAN_SRC/plugins/awg/plugin.json"
    [ -f "$manifest_src" ] || { echo "нет $manifest_src" >&2; exit 1; }
    cp "$manifest_src" "$D/usr/libexec/hiawan/plugin-$plugin.json"
    [ ! -f "$src.minisig" ] || cp "$src.minisig" "$D/usr/libexec/hiawan/plugin-$plugin.minisig"
    [ ! -f "$src.json.minisig" ] || cp "$src.json.minisig" "$D/usr/libexec/hiawan/plugin-$plugin.json.minisig"
    chmod 0755 "$D/usr/libexec/hiawan/plugin-$plugin"
    if [ "$plugin" = fptn ]; then
        mkdir -p "$D/usr/bin"
        cp "$BIN/fptn-tcp-probe" "$D/usr/bin/fptn-tcp-probe"
        chmod 0755 "$D/usr/bin/fptn-tcp-probe"
    fi
    if [ "$plugin" = awg ]; then
        deps="ip-full kmod-wireguard"
    else
        deps="ca-bundle"
    fi
    mkpkg "hiawan-plugin-$plugin" "Hiawan $plugin plugin" "$deps"
done

(cd "$OUT" && sha256sum ./*.ipk >SHA256SUMS)
sign_release_sums "$OUT" '*.ipk'
echo "Готово: $OUT"
