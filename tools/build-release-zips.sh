#!/bin/sh
# Упаковка release-архива Hiawan в формате, который ожидает install-hiawan.sh:
#   hiawan-<VERSION>-<OWRT>-<ARCH>-<FORMAT>.zip
# Внутри: подписанные пакеты (*.apk/*.ipk), zapret2-apk-key.pem (для apk)
# и SHA256SUMS.
#
#   PKG_DIR=/tmp/opencode/apks-mipsel VERSION=0.1.0-r1 OWRT=25.12.5 \
#   ARCH=mipsel_24kc FORMAT=apk OUT=/tmp/opencode/release \
#   sh tools/build-release-zips.sh
set -eu

PKG_DIR=${PKG_DIR:?PKG_DIR обязателен}
OUT=${OUT:-/tmp/opencode/release}
VERSION=${VERSION:-0.1.0-r1}
OWRT=${OWRT:?OWRT обязателен}
ARCH=${ARCH:?ARCH обязателен}
FORMAT=${FORMAT:-apk}
APK_SIGN_PUB=${APK_SIGN_PUB:-/home/vasek/zapret2-keys/public-key.pem}
ALLOW_NO_KMOD=${ALLOW_NO_KMOD:-0}
SDK=${SDK:-/home/vasek/zapret2-mipsel/openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64}

case "$FORMAT" in apk|ipk) ;; *) echo "FAIL: FORMAT должен быть apk или ipk" >&2; exit 1 ;; esac
[ -d "$PKG_DIR" ] || { echo "FAIL: нет каталога $PKG_DIR" >&2; exit 1; }
[ -n "$(find "$PKG_DIR" -maxdepth 1 -type f -name "*.$FORMAT" -print -quit)" ] || {
    echo "FAIL: в $PKG_DIR нет *.$FORMAT" >&2; exit 1;
}

WORK=$(mktemp -d /tmp/hiawan-release.XXXXXX)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
STAGE="$WORK/stage"
mkdir -p "$STAGE" "$OUT"

for f in "$PKG_DIR"/*."$FORMAT"; do
    [ -f "$f" ] && cp "$f" "$STAGE/"
done

if ! ls "$STAGE"/kmod-hiawan-* >/dev/null 2>&1; then
    if [ "$ALLOW_NO_KMOD" = 1 ]; then
        echo "WARN: в $PKG_DIR нет kmod-hiawan; архив будет без модуля ядра" >&2
    else
        echo "FAIL: в $PKG_DIR нет kmod-hiawan (нужен для установки строго под ядро)" >&2
        exit 1
    fi
fi

if [ "$FORMAT" = apk ]; then
    [ -f "$APK_SIGN_PUB" ] || { echo "FAIL: нет публичного ключа $APK_SIGN_PUB" >&2; exit 1; }
    cp "$APK_SIGN_PUB" "$STAGE/zapret2-apk-key.pem"
    chmod 0644 "$STAGE/zapret2-apk-key.pem"
    APK_BIN=${APK_BIN:-$SDK/staging_dir/host/bin/apk}
    [ -x "$APK_BIN" ] || { echo "FAIL: нет $APK_BIN" >&2; exit 1; }
    for f in "$STAGE"/*.apk; do
        "$APK_BIN" verify --keys-dir "$STAGE" "$f" >/dev/null 2>&1 || {
            echo "FAIL: APK не подписан ключом Zapret2 или повреждён: $(basename "$f")" >&2
            exit 1
        }
    done
fi

(
    cd "$STAGE"
    rm -f SHA256SUMS
    sha256sum * > SHA256SUMS
)

ARCHIVE="hiawan-$VERSION-$OWRT-$ARCH-$FORMAT.zip"
rm -f "$OUT/$ARCHIVE"
(
    cd "$STAGE"
    zip -q -X -9 "$OUT/$ARCHIVE" *
)
echo "OK: $OUT/$ARCHIVE"
sha256sum "$OUT/$ARCHIVE"
