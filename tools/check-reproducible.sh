#!/bin/sh
# §12 ТЗ: две независимые сборки с одинаковым SOURCE_DATE_EPOCH обязаны дать
# одинаковый sha256 всех userspace-бинарников. При расхождении — FAIL.
#
#   HIAWAN_REPRO_WORK=/tmp/opencode/hiawan-repro sh tools/check-reproducible.sh
set -eu
cd "$(dirname "$0")/.."
REPO=$(pwd)
. "$REPO/tools/repro-env.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }

WORK=${HIAWAN_REPRO_WORK:-/tmp/opencode/hiawan-repro}
TARGET=${HIAWAN_REPRO_TARGET:-x86_64-unknown-linux-gnu}
PACKAGES="-p hiawan-steerd -p hiawan-ctl -p hiawan-masque -p hiawan-box-connector -p hiawan-plugin-dnsd -p hiawan-plugin-fptn -p hiawan-plugin-awg -p hiawan-plugin-box"
BINARIES="hiawan-steerd hiawan-sign hiawan-ctl hiawan-masque hiawan-box-connector plugin-dnsd plugin-fptn fptn-tcp-probe plugin-box plugin-awg"

for tool in cargo sha256sum diff; do
    command -v "$tool" >/dev/null 2>&1 || fail "утилита $tool не найдена"
done

rm -rf "$WORK/a" "$WORK/b"
mkdir -p "$WORK/a" "$WORK/b"
for n in a b; do
    # shellcheck disable=SC2086
    CARGO_TARGET_DIR="$WORK/$n" cargo build --release --target "$TARGET" \
        $PACKAGES --bins >/dev/null || fail "сборка $n не удалась"
    OUTDIR="$WORK/$n/$TARGET/release"
    for b in $BINARIES; do
        [ -x "$OUTDIR/$b" ] || fail "нет бинарника $b в сборке $n ($OUTDIR)"
    done
done

(cd "$WORK/a/$TARGET/release" && sha256sum $BINARIES) >"$WORK/SHA256_A"
(cd "$WORK/b/$TARGET/release" && sha256sum $BINARIES) >"$WORK/SHA256_B"
diff -u "$WORK/SHA256_A" "$WORK/SHA256_B" || fail "две сборки имеют разные sha256"

printf '{"check":"reproducible","target":"%s","epoch":"%s","binaries":10,"identical_sha256":true,"work":"%s"}\n' \
    "$TARGET" "$SOURCE_DATE_EPOCH" "$WORK"
echo "OK: 10 бинарников (включая hiawan-sign, hiawan-box-connector, fptn-tcp-probe и plugin-box), две независимые сборки с sha256 совпадают" >&2
