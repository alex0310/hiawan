#!/bin/sh
# Сборка APK под mipsel_24kc (ramips/mt76x8, OpenWrt 25.12.6).
# Rust не поставляет готовый std для mipsel-unknown-linux-musl (tier 3),
# поэтому собираем std из rust-src через nightly -Z build-std.
set -eu
cd "$(dirname "$0")/.."

SDK=${SDK:-/home/vasek/zapret2-mipsel/openwrt-sdk-25.12.6-ramips-mt76x8_gcc-14.3.0_musl.Linux-x86_64}
KDIR="$SDK/build_dir/target-mipsel_24kc_musl/linux-ramips_mt76x8/linux-6.12.112"
TC=$(dirname "$(ls "$SDK"/staging_dir/toolchain-*/bin/mipsel-openwrt-linux-musl-gcc)")
OUT=${OUT:-/tmp/opencode/apks-mipsel}
WORK=${WORK:-/tmp/opencode/apkbuild-mipsel}
KMOD_SRC=${KMOD_SRC:-/tmp/opencode/kmod-mipsel}
KMOD_OUT=${KMOD_OUT:-/tmp/opencode/include}

# 1. userspace + std
STAGING_DIR="$SDK/staging_dir" \
CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER="$TC/mipsel-openwrt-linux-musl-gcc" \
CARGO_TARGET_DIR=/tmp/opencode/mipsel-target \
cargo +nightly build -Z build-std=std,panic_abort --release \
    --target mipsel-unknown-linux-musl --workspace --bins

# tools/build-apks.sh ищет бинарники в target/<TARGET>/release
mkdir -p target/mipsel-unknown-linux-musl/release
for bin in fptn-tcp-probe hiawan-ctl hiawan-masque hiawan-sign \
    hiawan-steerd plugin-awg plugin-box plugin-dnsd plugin-fptn; do
    cp -a "/tmp/opencode/mipsel-target/mipsel-unknown-linux-musl/release/$bin" \
        target/mipsel-unknown-linux-musl/release/
done

# 2. kmod из kmod/ под ядро SDK (не трогаем aarch64 hiawan.ko в репо)
rm -rf "$KMOD_SRC" "$KMOD_OUT"
cp -a kmod "$KMOD_SRC"
cp -a include "$KMOD_OUT"
find "$KMOD_SRC" -maxdepth 1 -type f ! -name '*.c' ! -name '*.h' \
    ! -name 'Kbuild' ! -name 'Makefile' -delete
STAGING_DIR="$SDK/staging_dir" PATH="$TC:$PATH" \
    make -C "$KDIR" M="$KMOD_SRC" ARCH=mips CROSS_COMPILE=mipsel-openwrt-linux-musl- modules

# 3. APK
KERNEL_DEP=${KERNEL_DEP:-'kernel=6.12.112~a846a534ded0ac8aee22713ce7931f3e-r1'}
HIAWAN_SRC="$(pwd)" SDK="$SDK" TARGET=mipsel-unknown-linux-musl ARCH=mipsel_24kc \
    WORK="$WORK" OUT="$OUT" KMOD_KO="$KMOD_SRC/hiawan.ko" KERNEL_DEP="$KERNEL_DEP" \
    STAGING_DIR="$SDK/staging_dir" sh tools/build-apks.sh

echo "Готово: $OUT"
