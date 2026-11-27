#!/bin/sh
# Сборка userspace-пакетов .apk из уже собранных статических musl-бинарников
# и файлов feed. Воспроизводимость: один источник — feeds/hiawan/hiawan/Makefile
# (список файлов/зависимостей), бинарники берутся из target/<TARGET>/release.
#
#   HIAWAN_SRC=/home/vasek/hiawan \
#   SDK=/path/to/openwrt-sdk-25.12.6-... \
#   sh tools/build-apks.sh
#
# Ядерный модуль собирается отдельно и строго под версию ядра роутера.
#   KMOD_KO=/path/to/hiawan.ko   — свежая сборка из kmod/ с текущей битовой картой
#   KMOD_APK=/path/to/kmod.apk   — готовый пакет (только если KMOD_KO не задан)
# KERNEL_DEP можно взять из старого kmod-apk через `apk adbdump`.
# INDEX_DIR=/path/to/signed-index — опционально: index.json(.sig) и keys/*.pub
#   из tools/sign-release.sh. Без него пакет собирается для shipped-конфига,
#   где require_index_signatures=0. Приватный seed в пакет НЕ попадает.
set -eu

HIAWAN_SRC=${HIAWAN_SRC:-/home/vasek/hiawan}
SDK=${SDK:-/home/vasek/zapret2-mipsel/openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64}
TARGET=${TARGET:-aarch64-unknown-linux-musl}
ARCH=${ARCH:-aarch64_cortex-a53}
VERSION=${VERSION:-0.1.0-r1}
WORK=${WORK:-/tmp/opencode/apkbuild-final}
OUT=${OUT:-/tmp/opencode/apks-final}
KMOD_APK=${KMOD_APK:-}
KMOD_KO=${KMOD_KO:-}
KERNEL_DEP=${KERNEL_DEP:-}

APK="$SDK/staging_dir/host/bin/apk"
BIN="$HIAWAN_SRC/target/$TARGET/release"
FILES="$HIAWAN_SRC/feeds/hiawan/hiawan/files"

for d in "$APK" "$BIN/hiawan-steerd" "$BIN/hiawan-ctl" "$BIN/hiawan-masque" \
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
        --files "$dir" \
        --output "$OUT/$name-$ver.apk"
    echo "apk: $name-$ver.apk ($(find "$dir" -type f | wc -l) файлов, vermagic $kver)"
}

# hiawan-steerd: бинарник + init/hotplug/nft/спека (как в Makefile).
D="$WORK/hiawan-steerd"
mkdir -p "$D/usr/sbin" "$D/etc/init.d" "$D/etc/hotplug.d/iface" \
         "$D/etc/config" "$D/etc/hiawan" "$D/run/hiawan" \
         "$D/usr/share/hiawan/nftables.d"
cp "$BIN/hiawan-steerd" "$D/usr/sbin/hiawan-steerd"
cp "$FILES/hiawan.init" "$D/etc/init.d/hiawan"
cp "$FILES/hiawan.hotplug" "$D/etc/hotplug.d/iface/95-hiawan"
cp "$FILES/hiawan.nft" "$D/usr/share/hiawan/nftables.d/hiawan.nft"
# Конфиги объявлены conffiles в Makefile: apk сохраняет пользовательские
# версии как *.apk-new и не перетирает их при обновлении пакета.
cp "$FILES/hiawan.config" "$D/etc/config/hiawan"
if [ "$EPHEMERAL_KEYS" = "1" ]; then
    sed -i "s/option allow_unsigned_plugins '0'/option allow_unsigned_plugins '1'/" \
        "$D/etc/config/hiawan"
fi
cp "$FILES/spec.json" "$D/etc/hiawan/spec.json"
# Подписанный каталог — только если оператор явно подал результат подписи.
# Никаких «доверенных репозиториев» и автообновлений: файлы локальные.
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
    echo "WARN: INDEX_DIR не задан; index.json(.sig) в apk не включён (require_index_signatures=0)" >&2
fi
# apk mkpkg сохраняет режим исходных файлов: init-скрипты и hotplug обязаны
# быть исполняемыми, иначе procd не сможет стартовать демон после установки.
chmod 0755 "$D/etc/init.d/hiawan" "$D/etc/hotplug.d/iface/95-hiawan"
chmod 0600 "$D/etc/hiawan/spec.json"
mkpkg hiawan-steerd "Hiawan steerd daemon" \
    "hiawan-ctl hiawan-plugin-dnsd hiawan-plugin-fptn hiawan-plugin-awg ip-full kmod-nft-netdev kmod-nft-queue nftables" \
    "hiawan-steerd-any"

# hiawan-ctl: CLI и утилита установки (без секретов).
D="$WORK/hiawan-ctl"
mkdir -p "$D/usr/bin" "$D/usr/sbin"
cp "$BIN/hiawan-ctl" "$D/usr/bin/hiawan-ctl"
cp "$FILES/install.sh" "$D/usr/sbin/hiawan-install"
chmod 0755 "$D/usr/bin/hiawan-ctl" "$D/usr/sbin/hiawan-install"
mkpkg hiawan-ctl "Hiawan control CLI" \
    "ca-bundle hiawan-masque ip-full nftables" \
    "hiawan-ctl-any"

# hiawan-masque: демон CONNECT-IP + init-скрипт. Секретный конфиг не в пакете.
D="$WORK/hiawan-masque"
mkdir -p "$D/usr/sbin" "$D/etc/init.d"
cp "$BIN/hiawan-masque" "$D/usr/sbin/hiawan-masque"
cp "$FILES/hiawan.masque.init" "$D/etc/init.d/hiawan-masque"
chmod 0755 "$D/usr/sbin/hiawan-masque" "$D/etc/init.d/hiawan-masque"
mkpkg hiawan-masque "Hiawan MASQUE tunnel" \
    "ip-full kmod-tun nftables" \
    "hiawan-masque-any"

# Плагины: бинарник + plugin.json (+ подписи, если есть). awg — короткоживущий
# конфигуратор, остальные — резидентные; оба класса упаковываются одинаково.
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

sign_release_sums "$OUT"
echo "Готово: $OUT"
