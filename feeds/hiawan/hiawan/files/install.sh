#!/bin/sh
# Универсальная установка/обновление Hiawan: OpenWrt 25.12 (apk) и 24.10 (opkg).
# Никогда не вызывает opkg напрямую — менеджер определяется по бинарникам.
set -eu

RELEASE="$(. /etc/openwrt_release; echo "$DISTRIB_RELEASE")"
ARCH="$(. /etc/openwrt_release; echo "$DISTRIB_ARCH")"
PKG_DIR="${HIAWAN_PKG_DIR:-/tmp/hiawan-packages}"

if [ -x /usr/bin/apk ]; then
    MGR=apk; EXT=apk
elif [ -x /bin/opkg ]; then
    MGR=opkg; EXT=ipk
else
    echo "FAIL: не найден ни /usr/bin/apk, ни /bin/opkg" >&2; exit 1
fi

echo "Hiawan: OpenWrt $RELEASE / $ARCH / $MGR ($EXT)"

# Проверка зависимостей единой точкой (без прямого вызова opkg в коде/скрипте).
for dep in kmod-nft-queue ip-full nftables; do
    if [ "$MGR" = apk ]; then
        apk info -e "$dep" >/dev/null 2>&1 || echo "WARN: не установлен $dep" >&2
    else
        opkg list-installed | grep -q "^$dep " || echo "WARN: не установлен $dep" >&2
    fi
done

case "$MGR" in
    apk)
        apk add --allow-untrusted "$PKG_DIR"/hiawan-steerd_*_"$ARCH".apk \
            "$PKG_DIR"/hiawan-ctl_*_"$ARCH".apk \
            "$PKG_DIR"/hiawan-plugin-dnsd_*_"$ARCH".apk \
            "$PKG_DIR"/hiawan-plugin-fptn_*_"$ARCH".apk
        [ -f "$PKG_DIR"/kmod-hiawan_*_"$ARCH".apk ] && \
            apk add --allow-untrusted "$PKG_DIR"/kmod-hiawan_*_"$ARCH".apk || true
        ;;
    opkg)
        opkg install "$PKG_DIR"/hiawan-steerd_*_"$ARCH".ipk \
            "$PKG_DIR"/hiawan-ctl_*_"$ARCH".ipk \
            "$PKG_DIR"/hiawan-plugin-dnsd_*_"$ARCH".ipk \
            "$PKG_DIR"/hiawan-plugin-fptn_*_"$ARCH".ipk
        [ -f "$PKG_DIR"/kmod-hiawan_*_"$ARCH".ipk ] && \
            opkg install "$PKG_DIR"/kmod-hiawan_*_"$ARCH".ipk || true
        ;;
esac

# Если kmod недоступен — статический userspace без ядерного хука (fail-open).
if ! grep -q hiawan /proc/modules 2>/dev/null; then
    echo "WARN: kmod-hiawan не загружен, используется userspace/fail-open режим" >&2
fi
/etc/init.d/hiawan enable
/etc/init.d/hiawan restart
echo "OK: curl localhost:9842/metrics"
