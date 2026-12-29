#!/bin/sh
# Общие этапы сборки userspace-пакетов .apk (25.12) и .ipk (24.10).
# вызывающий скрипт задаёт WORK/OUT до подключения и реализует mkpkg().
# Никаких приватных ключей: ключи-env создаёт эфемерные пары вне пакета.

pkg_env() {
    HIAWAN_SRC=${HIAWAN_SRC:-/home/vasek/hiawan}
    TARGET=${TARGET:-aarch64-unknown-linux-musl}
    ARCH=${ARCH:-aarch64_cortex-a53}
    VERSION=${VERSION:-0.9.0-r1}
    BIN="$HIAWAN_SRC/target/$TARGET/release"
    FILES="$HIAWAN_SRC/feeds/hiawan/hiawan/files"
}

pkg_check_binaries() {
    for d in "$BIN/hiawan-steerd" "$BIN/hiawan-ctl" "$BIN/hiawan-masque" \
             "$BIN/plugin-dnsd" "$BIN/plugin-fptn" "$BIN/fptn-tcp-probe" \
             "$BIN/plugin-box" "$BIN/plugin-awg"; do
        [ -e "$d" ] || { echo "нет $d" >&2; exit 1; }
    done
}

pkg_prepare() {
    [ -n "${WORK:-}" ] || { echo "WORK не задан" >&2; exit 1; }
    [ -n "${OUT:-}" ] || { echo "OUT не задан" >&2; exit 1; }
    rm -rf "$WORK" "$OUT"
    mkdir -p "$WORK" "$OUT"
    . "$HIAWAN_SRC/tools/repro-env.sh"
    . "$HIAWAN_SRC/tools/keys-env.sh"
    if [ -z "${INDEX_DIR:-}" ]; then
        make_signed_index "$WORK/signed-index"
        if [ -n "$SIGNED_INDEX_DIR" ]; then
            INDEX_DIR=$SIGNED_INDEX_DIR
        fi
    fi
}

pkg_stage_steerd() {
    d=$1
    mkdir -p "$d/usr/sbin" "$d/etc/init.d" "$d/etc/hotplug.d/iface" \
             "$d/etc/config" "$d/etc/hiawan" "$d/run/hiawan" \
             "$d/usr/share/hiawan/nftables.d"
    cp "$BIN/hiawan-steerd" "$d/usr/sbin/hiawan-steerd"
    cp "$FILES/hiawan-fptn-firewall" "$d/usr/sbin/hiawan-fptn-firewall"
    cp "$FILES/hiawan-cleanup" "$d/usr/sbin/hiawan-cleanup"
    cp "$FILES/hiawan-plugin-pkg" "$d/usr/sbin/hiawan-plugin-pkg"
    cp "$FILES/hiawan.init" "$d/etc/init.d/hiawan"
    cp "$FILES/hiawan.hotplug" "$d/etc/hotplug.d/iface/95-hiawan"
    cp "$FILES/hiawan.nft" "$d/usr/share/hiawan/nftables.d/hiawan.nft"
    cp "$FILES/hiawan.config" "$d/etc/config/hiawan"
    if [ "$EPHEMERAL_KEYS" = "1" ]; then
        sed -i "s/option allow_unsigned_plugins '0'/option allow_unsigned_plugins '1'/" \
            "$d/etc/config/hiawan"
    fi
    cp "$FILES/spec.json" "$d/etc/hiawan/spec.json"
    if [ -n "${INDEX_DIR:-}" ] && [ -f "$INDEX_DIR/index.json" ] && [ -f "$INDEX_DIR/index.json.sig" ]; then
        mkdir -p "$d/etc/hiawan/keys/index" "$d/etc/hiawan/keys/plugins" "$d/etc/hiawan/keys/protocols"
        cp "$INDEX_DIR/index.json" "$d/etc/hiawan/index.json"
        cp "$INDEX_DIR/index.json.sig" "$d/etc/hiawan/index.json.sig"
        for key in index plugins protocols; do
            [ ! -f "$INDEX_DIR/keys/$key.pub" ] || cp "$INDEX_DIR/keys/$key.pub" "$d/etc/hiawan/keys/$key/$key.pub"
        done
        chmod 0644 "$d/etc/hiawan/index.json" "$d/etc/hiawan/index.json.sig"
        for key in index plugins protocols; do
            [ ! -f "$INDEX_DIR/keys/$key/$key.pub" ] || chmod 0644 "$d/etc/hiawan/keys/$key/$key.pub"
        done
    else
        echo "WARN: INDEX_DIR не задан; index.json(.sig) в пакет не включён (require_index_signatures=0)" >&2
    fi
    chmod 0755 "$d/etc/init.d/hiawan" "$d/etc/hotplug.d/iface/95-hiawan" \
               "$d/usr/sbin/hiawan-fptn-firewall" "$d/usr/sbin/hiawan-cleanup" \
               "$d/usr/sbin/hiawan-plugin-pkg"
    chmod 0600 "$d/etc/hiawan/spec.json"
}

pkg_stage_ctl() {
    d=$1
    mkdir -p "$d/usr/bin" "$d/usr/sbin"
    cp "$BIN/hiawan-ctl" "$d/usr/bin/hiawan-ctl"
    cp "$FILES/install.sh" "$d/usr/sbin/hiawan-install"
    chmod 0755 "$d/usr/bin/hiawan-ctl" "$d/usr/sbin/hiawan-install"
}

pkg_stage_masque() {
    d=$1
    mkdir -p "$d/usr/sbin" "$d/etc/init.d"
    cp "$BIN/hiawan-masque" "$d/usr/sbin/hiawan-masque"
    cp "$FILES/hiawan.masque.init" "$d/etc/init.d/hiawan-masque"
    chmod 0755 "$d/usr/sbin/hiawan-masque" "$d/etc/init.d/hiawan-masque"
}

pkg_stage_plugin() {
    plugin=$1
    d=$2
    mkdir -p "$d/usr/libexec/hiawan"
    src="$BIN/plugin-$plugin"
    cp "$src" "$d/usr/libexec/hiawan/plugin-$plugin"
    manifest_src="$HIAWAN_SRC/plugins/plugin-$plugin/plugin.json"
    [ -f "$manifest_src" ] || manifest_src="$HIAWAN_SRC/plugins/awg/plugin.json"
    [ -f "$manifest_src" ] || { echo "нет $manifest_src" >&2; exit 1; }
    cp "$manifest_src" "$d/usr/libexec/hiawan/plugin-$plugin.json"
    # Подписи ephemeral-ключа НЕ должны попадать в shipped-пакет: на роутере
    # .minisig всё равно проверяется, и Key ID вне пула доверия ломает apply
    # плагина, хотя require_manifest_signatures=0 и allow_unsigned_plugins=1.
    if [ "$EPHEMERAL_KEYS" = "0" ]; then
        [ ! -f "$src.minisig" ] || cp "$src.minisig" "$d/usr/libexec/hiawan/plugin-$plugin.minisig"
        [ ! -f "$src.json.minisig" ] || cp "$src.json.minisig" "$d/usr/libexec/hiawan/plugin-$plugin.json.minisig"
    else
        echo "NOTE: plugin-$plugin: dev-подписи не включены (нет ключей релиза)" >&2
    fi
    chmod 0755 "$d/usr/libexec/hiawan/plugin-$plugin"
    if [ "$plugin" = fptn ]; then
        mkdir -p "$d/usr/bin"
        cp "$BIN/fptn-tcp-probe" "$d/usr/bin/fptn-tcp-probe"
        chmod 0755 "$d/usr/bin/fptn-tcp-probe"
    fi
}
