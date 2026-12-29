#!/bin/sh
# Локальная установка минимального набора Hiawan из каталога пакетов.
# Основной установщик для релизов — install-hiawan.sh в корне репозитория.
set -eu

RELEASE="$(. /etc/openwrt_release; echo "$DISTRIB_RELEASE")"
ARCH="$(. /etc/openwrt_release; echo "$DISTRIB_ARCH")"
KVER="$(uname -r)"
PKG_DIR="${HIAWAN_PKG_DIR:-/tmp/hiawan-packages}"

if [ -x /usr/bin/apk ]; then
    MGR=apk; EXT=apk
elif [ -x /bin/opkg ]; then
    MGR=opkg; EXT=ipk
else
    echo "FAIL: не найден ни /usr/bin/apk, ни /bin/opkg" >&2; exit 1
fi

echo "Hiawan: OpenWrt $RELEASE / $ARCH / $MGR ($EXT)"

if [ "$MGR" = apk ]; then
    KMOD=$(ls "$PKG_DIR"/kmod-hiawan-"$KVER"-*.apk 2>/dev/null | head -n 1 || true)
    STEERD=$(ls "$PKG_DIR"/hiawan-steerd-*.apk 2>/dev/null | head -n 1 || true)
    CTL=$(ls "$PKG_DIR"/hiawan-ctl-*.apk 2>/dev/null | head -n 1 || true)
    DNSD=$(ls "$PKG_DIR"/hiawan-plugin-dnsd-*.apk 2>/dev/null | head -n 1 || true)
    LUCI=$(ls "$PKG_DIR"/luci-app-hiawan-*.apk 2>/dev/null | head -n 1 || true)
else
    KMOD=$(ls "$PKG_DIR"/kmod-hiawan_"$KVER"-*.ipk 2>/dev/null | head -n 1 || true)
    STEERD=$(ls "$PKG_DIR"/hiawan-steerd_*_"$ARCH".ipk 2>/dev/null | head -n 1 || true)
    CTL=$(ls "$PKG_DIR"/hiawan-ctl_*_"$ARCH".ipk 2>/dev/null | head -n 1 || true)
    DNSD=$(ls "$PKG_DIR"/hiawan-plugin-dnsd_*_"$ARCH".ipk 2>/dev/null | head -n 1 || true)
    LUCI=$(ls "$PKG_DIR"/luci-app-hiawan_*_all.ipk 2>/dev/null | head -n 1 || true)
fi

for f in "$KMOD" "$STEERD" "$CTL" "$DNSD"; do
    [ -n "$f" ] && [ -f "$f" ] || {
        echo "FAIL: нет обязательного пакета Hiawan в $PKG_DIR (kmod для ядра $KVER)" >&2
        exit 1
    }
done

for dep in ip-full nftables kmod-nft-queue kmod-nft-netdev ca-bundle curl; do
    if [ "$MGR" = apk ]; then
        apk info -e "$dep" >/dev/null 2>&1 && continue
        apk add --no-cache "$dep" || exit 1
    else
        opkg list-installed 2>/dev/null | grep -q "^$dep " && continue
        opkg install "$dep" || exit 1
    fi
done

upload_untrusted=""
if [ "$MGR" = apk ]; then
    [ -f /etc/apk/keys/zapret2-apk-key.pem ] || upload_untrusted="--allow-untrusted"
    apk add --no-cache $upload_untrusted --force-non-repository "$KMOD" || exit 1
    modprobe hiawan >/dev/null 2>&1 || true
    apk add --no-cache $upload_untrusted --force-non-repository "$DNSD" "$CTL" || exit 1
    if [ -n "$LUCI" ] && apk info -e luci-base >/dev/null 2>&1; then
        apk add --no-cache $upload_untrusted --force-non-repository "$STEERD" "$LUCI" || exit 1
    else
        apk add --no-cache $upload_untrusted --force-non-repository "$STEERD" || exit 1
    fi
else
    opkg install "$DNSD" "$CTL" || exit 1
    if [ -n "$LUCI" ] && opkg list-installed 2>/dev/null | grep -q '^luci-base '; then
        opkg install "$STEERD" "$LUCI" || exit 1
    else
        opkg install "$STEERD" || exit 1
    fi
    opkg install "$KMOD" || exit 1
fi

grep -q '^hiawan ' /proc/modules 2>/dev/null || echo "WARN: kmod-hiawan не загружен" >&2
/etc/init.d/hiawan enable
/etc/init.d/hiawan restart
echo "OK: curl localhost:9842/metrics"
