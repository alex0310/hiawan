#!/bin/sh
# Сборка kmod-hiawan под матрицу ядер OpenWrt для mipsel_24kc и aarch64_cortex-a53.
# Для каждой строки матрицы скачивается/берётся SDK OpenWrt, из него берутся
# LINUX_VERSION и LINUX_VERMAGIC (kernel-hash), собирается hiawan.ko и
# упаковывается пакет: .apk для 25.12 (apk) и .ipk для 24.10 (opkg).
#
#   sh tools/build-kmods.sh [--arch ARCH] [--kernel KVER] [--out DIR]
#                          [--sdk-cache DIR] [--list] [--keep]
#
# Результат (по умолчанию /home/vasek/zapret2-mipsel/kmods):
#   <arch>/apk/kmod-hiawan-<kver>-r1.apk
#   <arch>/ipk/kmod-hiawan_<kver>-r1_<arch>.ipk
#   <arch>/ko/hiawan-<owrt>-<kver>.ko
#   <arch>/meta/<owrt>-<kver>.tsv, manifest.tsv, SHA256SUMS
set -eu

HIAWAN_SRC=${HIAWAN_SRC:-$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)}
export HIAWAN_SRC
. "$HIAWAN_SRC/tools/repro-env.sh"

SDK_ROOT=${SDK_ROOT:-/home/vasek/zapret2-mipsel}
SDK_CACHE=${SDK_CACHE:-$SDK_ROOT/sdk-cache}
OUT=${OUT:-$SDK_ROOT/kmods}
APK_SIGN_KEY=${APK_SIGN_KEY-/home/vasek/zapret2-keys/private-key.pem}
APK_SIGN_PUB=${APK_SIGN_PUB:-/home/vasek/zapret2-keys/public-key.pem}
WORKBASE=${WORKBASE:-/tmp/opencode}
OPT_ARCH=all
OPT_KERNEL=all
LIST=0
KEEP=0

die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
log() { printf '%s\n' "$*" >&2; }

usage() {
    cat <<'EOF'
Использование: sh tools/build-kmods.sh [опции]
  --arch ARCH       mipsel_24kc | aarch64_cortex-a53 | all (по умолчанию all)
  --kernel KVER     собрать только указанное ядро (например 6.6.127)
  --out DIR         каталог результатов (по умолчанию .../kmods)
  --sdk-cache DIR   кэш архивов SDK (по умолчанию .../sdk-cache)
  --list            показать матрицу и выйти
  --keep            не удалять временный каталог сборки
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --arch) shift; [ $# -gt 0 ] || die "нужен --arch"; OPT_ARCH=$1 ;;
        --kernel) shift; [ $# -gt 0 ] || die "нужен --kernel"; OPT_KERNEL=$1 ;;
        --out) shift; [ $# -gt 0 ] || die "нужен --out"; OUT=$1 ;;
        --sdk-cache) shift; [ $# -gt 0 ] || die "нужен --sdk-cache"; SDK_CACHE=$1 ;;
        --list) LIST=1 ;;
        --keep) KEEP=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "неизвестная опция: $1" ;;
    esac
    shift
done

# owrt|sdk_target|target_path|pkg_arch|linux_arch|cross_prefix|kernel|kernel_hash|format|gcc
ROWS='24.10.5|ramips-mt76x8|ramips/mt76x8|mipsel_24kc|mips|mipsel-openwrt-linux-musl-|6.6.119|83277e73d11a8435301cf48afe8779ec|ipk|13.3.0
24.10.5|mediatek-filogic|mediatek/filogic|aarch64_cortex-a53|arm64|aarch64-openwrt-linux-musl-|6.6.119|6a9e125268c43e0bae8cecb014c8ab03|ipk|13.3.0
24.10.6|ramips-mt76x8|ramips/mt76x8|mipsel_24kc|mips|mipsel-openwrt-linux-musl-|6.6.127|4ca73159125334b180ac4bba6dc45839|ipk|13.3.0
24.10.6|mediatek-filogic|mediatek/filogic|aarch64_cortex-a53|arm64|aarch64-openwrt-linux-musl-|6.6.127|43cbcde0affaaf16309bb4ab09799e9a|ipk|13.3.0
24.10.7|ramips-mt76x8|ramips/mt76x8|mipsel_24kc|mips|mipsel-openwrt-linux-musl-|6.6.141|4ca73159125334b180ac4bba6dc45839|ipk|13.3.0
24.10.7|mediatek-filogic|mediatek/filogic|aarch64_cortex-a53|arm64|aarch64-openwrt-linux-musl-|6.6.141|43cbcde0affaaf16309bb4ab09799e9a|ipk|13.3.0
24.10.8|ramips-mt76x8|ramips/mt76x8|mipsel_24kc|mips|mipsel-openwrt-linux-musl-|6.6.144|4ca73159125334b180ac4bba6dc45839|ipk|13.3.0
24.10.8|mediatek-filogic|mediatek/filogic|aarch64_cortex-a53|arm64|aarch64-openwrt-linux-musl-|6.6.144|43cbcde0affaaf16309bb4ab09799e9a|ipk|13.3.0
25.12.5|ramips-mt76x8|ramips/mt76x8|mipsel_24kc|mips|mipsel-openwrt-linux-musl-|6.12.94|2fe195f1cc4f533c70c3c6ea555ac460|apk|14.3.0
25.12.5|mediatek-filogic|mediatek/filogic|aarch64_cortex-a53|arm64|aarch64-openwrt-linux-musl-|6.12.94|5a6c1f71be683ae9980b15d3ce73e24d|apk|14.3.0
25.12.6|ramips-mt76x8|ramips/mt76x8|mipsel_24kc|mips|mipsel-openwrt-linux-musl-|6.12.112|a846a534ded0ac8aee22713ce7931f3e|apk|14.3.0
25.12.6|mediatek-filogic|mediatek/filogic|aarch64_cortex-a53|arm64|aarch64-openwrt-linux-musl-|6.12.112|f0a7348f9cb959e1bf4d0447669b031e|apk|14.3.0
25.12.7|ramips-mt76x8|ramips/mt76x8|mipsel_24kc|mips|mipsel-openwrt-linux-musl-|6.12.122|78608a14c7bef7b00a847b58e6ce0f2a|apk|14.3.0
25.12.7|mediatek-filogic|mediatek/filogic|aarch64_cortex-a53|arm64|aarch64-openwrt-linux-musl-|6.12.122|d8fec27422a1f85c9ef6749beff86102|apk|14.3.0'

if [ "$LIST" = 1 ]; then
    printf 'arch\towrt\tkernel\tkernel_hash\tformat\n'
    printf '%s\n' "$ROWS" | while IFS='|' read -r owrt sdk_target target_path arch larch cross kver hash fmt gcc; do
        [ -n "$owrt" ] || continue
        printf '%s\t%s\t%s\t%s\t%s\n' "$arch" "$owrt" "$kver" "$hash" "$fmt"
    done
    exit 0
fi

case "$APK_SIGN_KEY" in
    "") ;;
    *) [ -f "$APK_SIGN_KEY" ] || die "нет ключа подписи APK: $APK_SIGN_KEY"
       [ "$(stat -c '%a' "$APK_SIGN_KEY" 2>/dev/null || echo 000)" = 600 ] ||
           die "ключ подписи APK должен быть 0600: $APK_SIGN_KEY" ;;
esac
[ -f "$APK_SIGN_PUB" ] || die "нет публичного ключа APK: $APK_SIGN_PUB"

mkdir -p "$SDK_CACHE" "$OUT" "$WORKBASE"
WORK=$(mktemp -d "$WORKBASE/kmodbuild.XXXXXX")
chmod 700 "$WORK"
cleanup() {
    [ "$KEEP" = 1 ] || rm -rf "$WORK"
    if [ "$KEEP" = 1 ]; then log "Временный каталог сохранён: $WORK"; fi
}
trap cleanup EXIT HUP INT TERM

sha_of() { sha256sum "$1" | awk '{print $1}'; }
kernel_hash_of() {
    sed -n 's/.*LINUX_VERMAGIC:=\$(if .*),\([0-9a-f][0-9a-f]*\))$/\1/p' "$1/include/kernel.mk" | head -n 1
}

# Загружает SDK в кэш и печатает путь к распакованному SDK; new_sdk=1,
# если каталог распакован во временный WORK и его надо удалить после строки.
resolve_sdk() {
    owrt=$1 sdk_target=$2 target_path=$3 gcc=$4
    sdk_name="openwrt-sdk-$owrt-$sdk_target"'_gcc-'"$gcc"'_musl.Linux-x86_64'
    sdk_path=""
    new_sdk=0
    for cand in "$SDK_ROOT/$sdk_name" "$SDK_ROOT"/sdk-*/"$sdk_name"; do
        if [ -d "$cand" ] && [ -f "$cand/Makefile" ]; then sdk_path=$cand; break; fi
    done
    if [ -n "$sdk_path" ]; then
        log "SDK: используем локальный $sdk_path"
        return 0
    fi
    tarball="$sdk_name.tar.zst"
    sums="$SDK_CACHE/$sdk_name.sha256"
    if [ ! -s "$sums" ]; then
        raw="$SDK_CACHE/$sdk_name.sha256sums"
        curl -fsSL --connect-timeout 20 --max-time 60 --retry 2 -o "$raw.part" \
            "https://downloads.openwrt.org/releases/$owrt/targets/$target_path/sha256sums" ||
            { rm -f "$raw.part"; die "не удалось получить sha256sums ($owrt/$target_path)"; }
        awk -v f="$tarball" '$2 == f || $2 == ("*" f) { print $1; exit }' "$raw.part" >"$sums.part"
        rm -f "$raw.part"
        [ -s "$sums.part" ] || { rm -f "$sums.part"; die "нет sha256 для $tarball в sha256sums ($owrt/$target_path)"; }
        mv "$sums.part" "$sums"
    fi
    expected=$(cat "$sums")
    cached="$SDK_CACHE/$tarball"
    if [ ! -f "$cached" ] || [ "$(sha_of "$cached")" != "$expected" ]; then
        log "Скачивание $tarball ($owrt/$target_path)..."
        rm -f "$cached.part"
        curl -fsSL --connect-timeout 20 --max-time 1800 --retry 3 -o "$cached.part" \
            "https://downloads.openwrt.org/releases/$owrt/targets/$target_path/$tarball" ||
            { rm -f "$cached.part"; die "не удалось скачать $tarball"; }
        [ "$(sha_of "$cached.part")" = "$expected" ] ||
            { rm -f "$cached.part"; die "sha256 не совпал для $tarball"; }
        mv "$cached.part" "$cached"
    fi
    log "Распаковка $tarball..."
    exp="$WORK/sdk-$owrt-$sdk_target"
    rm -rf "$exp"; mkdir -p "$exp"
    tar --zstd -xf "$cached" -C "$exp" || die "ошибка распаковки $tarball"
    sdk_path="$exp/$sdk_name"
    [ -f "$sdk_path/Makefile" ] || die "в архиве нет $sdk_name/Makefile"
    new_sdk=1
}

mkpkg_apk() {
    ko=$1 kver=$2 hash=$3 arch=$4 sdk_path=$5 bdir=$6
    apk="$sdk_path/staging_dir/host/bin/apk"
    [ -x "$apk" ] || die "нет host apk в SDK: $apk"
    d="$bdir/pkg-apk"; scripts="$bdir/scripts-apk"
    rm -rf "$d" "$scripts"
    mkdir -p "$d/etc/modules.d" "$d/lib/modules/$kver" "$scripts"
    printf 'hiawan\n' >"$d/etc/modules.d/90-hiawan"
    cp "$ko" "$d/lib/modules/$kver/hiawan.ko"
    chmod 0644 "$d/etc/modules.d/90-hiawan" "$d/lib/modules/$kver/hiawan.ko"
    cat >"$scripts/post-install" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="kmod-hiawan"
add_group_and_user
default_postinst
EOF
    cat >"$scripts/pre-deinstall" <<'EOF'
#!/bin/sh
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="kmod-hiawan"
default_prerm
EOF
    printf '#!/bin/sh\nexport PKG_UPGRADE=1\n' >"$scripts/post-upgrade"
    cat "$scripts/post-install" >>"$scripts/post-upgrade"
    chmod +x "$scripts"/*
    out="$OUT/$arch/apk/kmod-hiawan-$kver-r1.apk"
    mkdir -p "$OUT/$arch/apk"
    rm -f "$out"
    "$apk" mkpkg \
        --info "name:kmod-hiawan" \
        --info "version:$kver-r1" \
        --info "description:Hiawan thin netfilter hook (genl)" \
        --info "arch:$arch" \
        --info "license:GPL-2.0-only" \
        --info "origin:feeds/hiawan/net/hiawan" \
        --info "url:https://github.com/alex0310/hiawan" \
        --info "tags:openwrt:section=kernel" \
        --info "tags:openwrt:cpe=cpe:/o:linux:linux_kernel" \
        --info "depends:kernel=$kver~$hash-r1 kmod-nfnetlink kmod-nft-netdev kmod-nft-queue" \
        --info "provides:kmod-hiawan-any" \
        -s "post-install:$scripts/post-install" \
        -s "post-upgrade:$scripts/post-upgrade" \
        -s "pre-deinstall:$scripts/pre-deinstall" \
        ${APK_SIGN_KEY:+--sign-key "$APK_SIGN_KEY"} \
        --files "$d" --output "$out"
    keys="$bdir/apk-keys"
    mkdir -p "$keys"
    cp "$APK_SIGN_PUB" "$keys/zapret2-apk-key.pem"
    "$apk" verify --keys-dir "$keys" "$out" >/dev/null 2>&1 ||
        die "APK не прошёл проверку подписи: $out"
    pkg_file=$out
}

mkpkg_ipk() {
    ko=$1 kver=$2 hash=$3 arch=$4 bdir=$5
    d="$bdir/pkg-ipk"; tmp="$bdir/ipk-tmp"
    rm -rf "$d" "$tmp"
    mkdir -p "$d/etc/modules.d" "$d/lib/modules/$kver" "$d/CONTROL" "$tmp"
    printf 'hiawan\n' >"$d/etc/modules.d/90-hiawan"
    cp "$ko" "$d/lib/modules/$kver/hiawan.ko"
    chmod 0644 "$d/etc/modules.d/90-hiawan" "$d/lib/modules/$kver/hiawan.ko"
    cat >"$d/CONTROL/postinst" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst $0 $@
EOF
    cat >"$d/CONTROL/prerm" <<'EOF'
#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_prerm $0 $@
EOF
    chmod 0755 "$d/CONTROL/postinst" "$d/CONTROL/prerm"
    size=$(find "$d" -path "$d/CONTROL" -prune -o -type f -printf '%s\n' |
        awk '{s += $1} END {print s + 0}')
    cat >"$d/CONTROL/control" <<EOF
Package: kmod-hiawan
Version: $kver-r1
Depends: kernel (=$kver~$hash-r1), kmod-nfnetlink, kmod-nft-netdev, kmod-nft-queue
Source: feeds/hiawan/hiawan
SourceName: hiawan
License: GPL-2.0-only
Section: kernel
SourceDateEpoch: $SOURCE_DATE_EPOCH
CPE-ID: cpe:/o:linux:linux_kernel
Architecture: $arch
Installed-Size: $size
Description: Hiawan thin netfilter hook (genl)
EOF
    tar --format=gnu --numeric-owner --sort=name --owner=0 --group=0 \
        --mtime="@$SOURCE_DATE_EPOCH" -C "$d" --exclude=./CONTROL \
        -czf "$tmp/data.tar.gz" .
    tar --format=gnu --numeric-owner --sort=name --owner=0 --group=0 \
        --mtime="@$SOURCE_DATE_EPOCH" -C "$d/CONTROL" \
        -czf "$tmp/control.tar.gz" .
    printf '2.0\n' >"$tmp/debian-binary"
    out="$OUT/$arch/ipk/kmod-hiawan_$kver-r1_$arch.ipk"
    mkdir -p "$OUT/$arch/ipk"
    rm -f "$out"
    tar --format=gnu --numeric-owner --sort=name --owner=0 --group=0 \
        --mtime="@$SOURCE_DATE_EPOCH" -C "$tmp" \
        -czf "$out" ./debian-binary ./data.tar.gz ./control.tar.gz
    pkg_file=$out
}

build_row() {
    owrt=$1 sdk_target=$2 target_path=$3 arch=$4 larch=$5 cross=$6 kver=$7 exp_hash=$8 fmt=$9 gcc=${10}
    case "$OPT_ARCH" in all|"$arch") ;; *) return 0 ;; esac
    case "$OPT_KERNEL" in all|"$kver") ;; *) return 0 ;; esac

    log "=== $arch / OpenWrt $owrt / kernel $kver ($fmt) ==="
    resolve_sdk "$owrt" "$sdk_target" "$target_path" "$gcc"
    row_sdk=$sdk_path

    KDIR=$(find "$row_sdk/build_dir" -maxdepth 4 -type d -name "linux-$kver" | head -n 1)
    [ -n "$KDIR" ] && [ -f "$KDIR/Makefile" ] ||
        die "не найдены заголовки linux-$kver в SDK $row_sdk"
    [ -f "$KDIR/Module.symvers" ] && [ -f "$KDIR/.config" ] ||
        die "SDK не подготовлен (нет .config/Module.symvers) для $KDIR"
    actual=$(basename "$KDIR" | sed 's/^linux-//')
    [ "$actual" = "$kver" ] || die "ожидалось ядро $kver, в SDK $actual"
    hash=$(kernel_hash_of "$row_sdk")
    [ "${#hash}" = 32 ] || die "не удалось извлечь LINUX_VERMAGIC из $row_sdk/include/kernel.mk"
    [ "$hash" = "$exp_hash" ] ||
        die "kernel hash не совпал для $arch/$owrt/$kver: SDK=$hash ожидался=$exp_hash"

    bdir="$WORK/build-$arch-$kver"
    mkdir -p "$bdir/kmod" "$bdir/include"
    cp "$HIAWAN_SRC/kmod/hiawan_main.c" "$HIAWAN_SRC/kmod/Kbuild" "$bdir/kmod/"
    cp "$HIAWAN_SRC/include/"*.h "$bdir/include/"

    gcc_bin=$(ls "$row_sdk"/staging_dir/toolchain-*/bin/"${cross}gcc" 2>/dev/null | head -n 1)
    [ -n "$gcc_bin" ] || die "не найден компилятор ${cross}gcc в SDK $row_sdk"
    TC=$(dirname "$gcc_bin")
    log "  ядро: $kver, hash: $hash, cross: $cross"
    if ! STAGING_DIR="$row_sdk/staging_dir" PATH="$TC:$PATH" \
        make -C "$KDIR" M="$bdir/kmod" ARCH="$larch" CROSS_COMPILE="$cross" \
        modules >"$bdir/build.log" 2>&1; then
        tail -n 80 "$bdir/build.log" >&2
        die "ошибка сборки $arch/$kver"
    fi
    if grep -qE 'warning:|error:|WARNING:' "$bdir/build.log"; then
        cat "$bdir/build.log" >&2
        die "предупреждения/ошибки при сборке $arch/$kver"
    fi
    ko="$bdir/kmod/hiawan.ko"
    [ -f "$ko" ] || die "hiawan.ko не создан для $arch/$kver"
    vermagic=$(modinfo -F vermagic "$ko")
    case "$vermagic" in
        "$kver "*) ;;
        *) die "vermagic=$vermagic не совпадает с $kver ($arch)" ;;
    esac
    case "$arch:$vermagic" in
        mipsel_24kc:*MIPS32_R2*32BIT*) ;;
        aarch64_cortex-a53:*aarch64*) ;;
        *) die "vermagic=$vermagic не соответствует архитектуре $arch" ;;
    esac
    modinfo -F depends "$ko" | grep -q 'nf_conntrack' ||
        die "hiawan.ko ($arch/$kver) не зависит от nf_conntrack"

    if [ "$fmt" = apk ]; then
        mkpkg_apk "$ko" "$kver" "$hash" "$arch" "$row_sdk" "$bdir"
    else
        mkpkg_ipk "$ko" "$kver" "$hash" "$arch" "$bdir"
    fi

    mkdir -p "$OUT/$arch/ko" "$OUT/$arch/meta"
    ko_out="$OUT/$arch/ko/hiawan-$owrt-$kver.ko"
    cp "$ko" "$ko_out"
    meta="$OUT/$arch/meta/$owrt-$kver.tsv"
    pkg_sha=$(sha_of "$pkg_file")
    ko_sha=$(sha_of "$ko_out")
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$arch" "$owrt" "$kver" "$hash" "$vermagic" "$(basename "$pkg_file")" "$pkg_sha" "$ko_sha" >"$meta"
    log "  OK: $(basename "$pkg_file") ($pkg_sha), vermagic=$vermagic"

    if [ "$new_sdk" = 1 ]; then
        rm -rf "$WORK/sdk-$owrt-$sdk_target"
        new_sdk=0
    fi
}

while IFS='|' read -r owrt sdk_target target_path arch larch cross kver hash fmt gcc; do
    [ -n "$owrt" ] || continue
    build_row "$owrt" "$sdk_target" "$target_path" "$arch" "$larch" "$cross" "$kver" "$hash" "$fmt" "$gcc"
done <<EOF
$ROWS
EOF

if [ "$KEEP" = 1 ]; then
    cleanup >/dev/null 2>&1 || true
    trap - EXIT HUP INT TERM
fi

# manifest.tsv и SHA256SUMS по всем накопленным результатам
manifest="$OUT/manifest.tsv"
{
    printf 'arch\towrt\tkernel\tkernel_hash\tvermagic\tpackage\tsha256_pkg\tsha256_ko\n'
    find "$OUT" -path "$OUT/*/meta/*.tsv" -type f -print 2>/dev/null | sort |
        while IFS= read -r f; do cat "$f"; done
} >"$manifest.tmp"
mv "$manifest.tmp" "$manifest"
(
    cd "$OUT"
    find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.tmp -print0 |
        sort -z | xargs -0 sha256sum >SHA256SUMS.tmp
    mv SHA256SUMS.tmp SHA256SUMS
)
log "Готово: $OUT (пакетов: $(find "$OUT" -type f \( -name '*.apk' -o -name '*.ipk' \) | wc -l))"
