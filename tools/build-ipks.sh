#!/bin/sh
# Сборка userspace .ipk для OpenWrt 24.10/opkg из тех же статических musl-бинарников,
# что и .apk для 25.12. kmod-hiawan для ядер 6.6.x собирается отдельно
# (tools/build-kmods.sh) и добавляется в release-архив через KMOD_DIR.
# Пакеты собираются напрямую (debian-binary + data/control tar.gz),
# без `make package/...` и без root: uid/gid в архиве принудительно 0/0.
#
#   HIAWAN_SRC=/home/vasek/hiawan sh tools/build-ipks.sh
# INDEX_DIR — опционально: index.json(.sig) и keys/*.pub от tools/sign-release.sh.
#   Без него shipped-конфиг остаётся совместимым (require_index_signatures=0).
set -eu

WORK=${WORK:-/tmp/opencode/ipkbuild-24.10}
OUT=${OUT:-/tmp/opencode/ipks-24.10}

. "$(dirname "$0")/pkg-common.sh"
pkg_env
pkg_check_binaries
pkg_prepare
MTIME="@$SOURCE_DATE_EPOCH"

mkpkg() {
    name=$1 desc=$2 depends=$3 extra=${4:-} pkgarch=${5:-$ARCH}
    dir="$WORK/$name"
    tmp="$WORK/pkg-$name"
    mkdir -p "$dir/CONTROL" "$tmp"
    cat >"$dir/CONTROL/control" <<EOF
Package: $name
Version: $VERSION
Depends: $depends
Architecture: $pkgarch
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
        --mtime="$MTIME" -C "$tmp" -czf "$OUT/${name}_${VERSION}_${pkgarch}.ipk" \
        ./debian-binary ./data.tar.gz ./control.tar.gz
    echo "ipk: ${name}_${VERSION}_${pkgarch}.ipk"
}

D="$WORK/hiawan-steerd"
mkdir -p "$D/CONTROL"
pkg_stage_steerd "$D"
printf '/etc/config/hiawan\n/etc/hiawan/spec.json\n' >"$D/CONTROL/conffiles"
mkpkg hiawan-steerd "Hiawan steerd daemon" \
    "hiawan-ctl ip-full nftables kmod-nft-queue kmod-nft-netdev curl" \
    '[ -n "${IPKG_INSTROOT}" ] || /etc/init.d/hiawan enable'

D="$WORK/hiawan-ctl"
mkdir -p "$D/CONTROL"
pkg_stage_ctl "$D"
mkpkg hiawan-ctl "Hiawan control CLI" \
    "ca-bundle ip-full nftables curl"

D="$WORK/hiawan-masque"
mkdir -p "$D/CONTROL"
pkg_stage_masque "$D"
mkpkg hiawan-masque "Hiawan MASQUE tunnel" \
    "ip-full kmod-tun nftables"

# Плагины: бинарник + plugin.json (+ подписи, если есть).
for plugin in dnsd fptn box awg; do
    D="$WORK/hiawan-plugin-$plugin"
    mkdir -p "$D/CONTROL"
    pkg_stage_plugin "$plugin" "$D"
    if [ "$plugin" = awg ]; then
        deps="ip-full kmod-wireguard"
    elif [ "$plugin" = fptn ]; then
        deps="ca-bundle kmod-tun"
    else
        deps="ca-bundle"
    fi
    mkpkg "hiawan-plugin-$plugin" "Hiawan $plugin plugin" "$deps"
done

# LuCI-панель: только JSON-спека, ubus-объект "hiawan" через rpcd/ucode.
LUCI_FILES="$HIAWAN_SRC/feeds/hiawan/luci-app-hiawan/files"
if [ -d "$LUCI_FILES" ]; then
    D="$WORK/luci-app-hiawan"
    mkdir -p "$D"
    cp -a "$LUCI_FILES/." "$D/"
    find "$D" -type f -exec chmod 0644 {} +
    mkpkg luci-app-hiawan "LuCI app for Hiawan (JSON-only)" \
        "hiawan-ctl luci-base rpcd-mod-ucode" \
        '[ -n "${IPKG_INSTROOT}" ] || [ ! -x /etc/init.d/rpcd ] || /etc/init.d/rpcd restart >/dev/null 2>&1 || true' all
fi

(cd "$OUT" && sha256sum ./*.ipk >SHA256SUMS)
sign_release_sums "$OUT" '*.ipk'
echo "Готово: $OUT"
