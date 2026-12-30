#!/bin/sh
# Сборка userspace-пакетов .apk из уже собранных статических musl-бинарников
# и файлов feed. Воспроизводимость: один источник — feeds/hiawan/hiawan/Makefile
# (список файлов/зависимостей), бинарники берутся из target/<TARGET>/release.
#
#   HIAWAN_SRC=/home/vasek/hiawan \
#   SDK=/path/to/openwrt-sdk-25.12.6-... \
#   sh tools/build-apks.sh
#
# Ядерный модуль собирается отдельно и строго под версию ядра/таргет роутера
# (матрица 6.6/6.12: tools/build-kmods.sh).
#   KMOD_KO=/path/to/hiawan.ko   — свежая сборка из kmod/ с текущей битовой картой
#   KMOD_APK=/path/to/kmod.apk   — готовый пакет (только если KMOD_KO не задан)
#   APK_SIGN_KEY=/path/to/private.pem — ключ подписи APK (по умолчанию ключ Zapret2)
# KERNEL_DEP можно взять из старого kmod-apk через `apk adbdump`.
# INDEX_DIR=/path/to/signed-index — опционально: index.json(.sig) и keys/*.pub
#   из tools/sign-release.sh. Без него пакет собирается для shipped-конфига,
#   где require_index_signatures=0. Приватный seed в пакет НЕ попадает.
set -eu

WORK=${WORK:-/tmp/opencode/apkbuild-final}
OUT=${OUT:-/tmp/opencode/apks-final}
SDK=${SDK:-/home/vasek/zapret2-mipsel/openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64}
KMOD_APK=${KMOD_APK:-}
KMOD_KO=${KMOD_KO:-}
KERNEL_DEP=${KERNEL_DEP:-}
APK_SIGN_KEY=${APK_SIGN_KEY-/home/vasek/zapret2-keys/private-key.pem}

. "$(dirname "$0")/pkg-common.sh"
pkg_env
[ -e "$SDK/staging_dir/host/bin/apk" ] || { echo "нет apk в SDK" >&2; exit 1; }
pkg_check_binaries
pkg_prepare
APK="$SDK/staging_dir/host/bin/apk"
if [ -n "$APK_SIGN_KEY" ]; then
    [ -f "$APK_SIGN_KEY" ] || { echo "нет ключа подписи APK: $APK_SIGN_KEY" >&2; exit 1; }
    [ "$(stat -c '%a' "$APK_SIGN_KEY" 2>/dev/null || echo 000)" = "600" ] || {
        echo "ключ подписи APK должен быть 0600: $APK_SIGN_KEY" >&2; exit 1;
    }
    echo "APK sign key: $APK_SIGN_KEY" >&2
fi

mkpkg() {
    name=$1 desc=$2 depends=$3 provides=$4
    dir="$WORK/$name"
    scripts="$WORK/scripts-$name"
    mkdir -p "$scripts"
    cat >"$scripts/post-install" <<EOF
#!/bin/sh
[ "\${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s "\${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. \${IPKG_INSTROOT}/lib/functions.sh
export root="\${IPKG_INSTROOT}"
export pkgname="$name"
add_group_and_user
default_postinst
EOF
    if [ "$name" = "hiawan-steerd" ]; then
        printf '%s\n' '[ -n "${IPKG_INSTROOT}" ] || /etc/init.d/hiawan enable' >>"$scripts/post-install"
    elif [ "$name" = "luci-app-hiawan" ]; then
        printf '%s\n' '[ -n "${IPKG_INSTROOT}" ] || [ ! -x /etc/init.d/rpcd ] || /etc/init.d/rpcd restart >/dev/null 2>&1 || true' >>"$scripts/post-install"
    fi
    cat >"$scripts/pre-deinstall" <<EOF
#!/bin/sh
[ -s "\${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. \${IPKG_INSTROOT}/lib/functions.sh
export root="\${IPKG_INSTROOT}"
export pkgname="$name"
default_prerm
EOF
    printf '#!/bin/sh\nexport PKG_UPGRADE=1\n' >"$scripts/post-upgrade"
    cat "$scripts/post-install" >>"$scripts/post-upgrade"
    chmod +x "$scripts"/*
    "$APK" mkpkg \
        --info "name:$name" \
        --info "version:$VERSION" \
        --info "description:$desc" \
        --info "arch:$ARCH" \
        --info "license:GPL-3.0-only" \
        --info "origin:feeds/hiawan/net/hiawan" \
        --info "url:https://github.com/hiawan/hiawan" \
        --info "tags:openwrt:section=net" \
        --info "depends:$depends" \
        --info "provides:$provides" \
        -s "post-install:$scripts/post-install" \
        -s "post-upgrade:$scripts/post-upgrade" \
        -s "pre-deinstall:$scripts/pre-deinstall" \
        ${APK_SIGN_KEY:+--sign-key "$APK_SIGN_KEY"} \
        --files "$dir" \
        --output "$OUT/$name-$VERSION.apk"
    echo "apk: $name-$VERSION.apk ($(find "$dir" -type f | wc -l) файлов)"
}

# Ядерный модуль: метаданные совместимые с OpenWrt kmod-пакетом.
mkpkg_kmod() {
    ko=$1 kver=$2 kernel_dep=$3
    name=kmod-hiawan
    ver="$kver-r1"
    dir="$WORK/$name"
    scripts="$WORK/scripts-$name"
    mkdir -p "$dir/etc/modules.d" "$dir/lib/modules/$kver" "$scripts"
    printf 'hiawan\n' >"$dir/etc/modules.d/90-hiawan"
    cp "$ko" "$dir/lib/modules/$kver/hiawan.ko"
    chmod 0644 "$dir/etc/modules.d/90-hiawan" "$dir/lib/modules/$kver/hiawan.ko"
    cat >"$scripts/post-install" <<EOF
#!/bin/sh
[ "\${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s "\${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. \${IPKG_INSTROOT}/lib/functions.sh
export root="\${IPKG_INSTROOT}"
export pkgname="$name"
add_group_and_user
default_postinst
EOF
    cat >"$scripts/pre-deinstall" <<EOF
#!/bin/sh
[ -s "\${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. \${IPKG_INSTROOT}/lib/functions.sh
export root="\${IPKG_INSTROOT}"
export pkgname="$name"
default_prerm
EOF
    printf '#!/bin/sh\nexport PKG_UPGRADE=1\n' >"$scripts/post-upgrade"
    cat "$scripts/post-install" >>"$scripts/post-upgrade"
    chmod +x "$scripts"/*
    "$APK" mkpkg \
        --info "name:$name" \
        --info "version:$ver" \
        --info "description:Hiawan thin netfilter hook (genl)" \
        --info "arch:$ARCH" \
        --info "license:GPL-2.0-only" \
        --info "origin:feeds/hiawan/net/hiawan" \
        --info "tags:openwrt:section=kernel" \
        --info "tags:openwrt:cpe=cpe:/o:linux:linux_kernel" \
        --info "depends:$kernel_dep kmod-nfnetlink kmod-nft-netdev kmod-nft-queue" \
        --info "provides:kmod-hiawan-any" \
        -s "post-install:$scripts/post-install" \
        -s "post-upgrade:$scripts/post-upgrade" \
        -s "pre-deinstall:$scripts/pre-deinstall" \
        ${APK_SIGN_KEY:+--sign-key "$APK_SIGN_KEY"} \
        --files "$dir" \
        --output "$OUT/$name-$ver.apk"
    echo "apk: $name-$ver.apk ($(find "$dir" -type f | wc -l) файлов, vermagic $kver)"
}

D="$WORK/hiawan-steerd"
pkg_stage_steerd "$D"
mkpkg hiawan-steerd "Hiawan steerd daemon" \
    "hiawan-ctl ip-full nftables kmod-nft-queue kmod-nft-netdev curl" \
    "hiawan-steerd-any"

D="$WORK/hiawan-ctl"
pkg_stage_ctl "$D"
mkpkg hiawan-ctl "Hiawan control CLI" \
    "ca-bundle ip-full nftables curl" \
    "hiawan-ctl-any"

D="$WORK/hiawan-masque"
pkg_stage_masque "$D"
mkpkg hiawan-masque "Hiawan MASQUE tunnel" \
    "ip-full kmod-tun nftables" \
    "hiawan-masque-any"

# Плагины: бинарник + plugin.json (+ подписи, если есть). awg — короткоживущий
# конфигуратор, остальные — резидентные; оба класса упаковываются одинаково.
for plugin in dnsd fptn box awg; do
    D="$WORK/hiawan-plugin-$plugin"
    pkg_stage_plugin "$plugin" "$D"
    if [ "$plugin" = awg ]; then
        deps="ip-full kmod-wireguard"
    elif [ "$plugin" = fptn ]; then
        deps="ca-bundle kmod-tun"
    else
        deps="ca-bundle"
    fi
    mkpkg "hiawan-plugin-$plugin" "Hiawan $plugin plugin" \
        "$deps" \
        "hiawan-plugin-$plugin-any"
done

if [ -n "$KMOD_KO" ]; then
    [ -f "$KMOD_KO" ] || { echo "нет $KMOD_KO" >&2; exit 1; }
    kver=$(modinfo -F vermagic "$KMOD_KO" | awk '{print $1}')
    [ -n "$kver" ] || { echo "не удалось определить vermagic $KMOD_KO" >&2; exit 1; }
    if [ -z "$KERNEL_DEP" ] && [ -n "$KMOD_APK" ]; then
        KERNEL_DEP=$("$APK" adbdump "$KMOD_APK" 2>/dev/null | \
            awk '/^[[:space:]]*- kernel=/ {sub(/^[[:space:]]*- /, ""); print; exit}')
    fi
    [ -n "$KERNEL_DEP" ] || KERNEL_DEP="kernel=$kver"
    mkpkg_kmod "$KMOD_KO" "$kver" "$KERNEL_DEP"
elif [ -n "$KMOD_APK" ]; then
    cp "$KMOD_APK" "$OUT/"
    echo "kmod: $(basename "$KMOD_APK")"
fi

# LuCI-панель: только JSON-спека, ubus-объект "hiawan" через rpcd/ucode.
# В образ не попадают сторонняя FPTN-панель, её UCI-конфиг и адаптер (§5.6 ТЗ).
LUCI_FILES="$HIAWAN_SRC/feeds/hiawan/luci-app-hiawan/files"
if [ -d "$LUCI_FILES" ]; then
    D="$WORK/luci-app-hiawan"
    mkdir -p "$D"
    cp -a "$LUCI_FILES/." "$D/"
    find "$D" -type f -exec chmod 0644 {} +
    mkpkg luci-app-hiawan "LuCI app for Hiawan (JSON-only)" \
        "hiawan-ctl luci-base rpcd-mod-ucode" \
        "luci-app-hiawan-any"
fi

sign_release_sums "$OUT"
echo "Готово: $OUT"
