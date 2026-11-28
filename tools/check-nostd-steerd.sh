#!/bin/sh
# §1/§3 ТЗ: pure-часть `hiawan-steerd` обязана собираться как `#![no_std] + alloc`.
# I/O/ libc/сокеты/супервизор остаются за фичей `std-io`; демон и hiawan-sign
# требуют std и по-прежнему собираются по умолчанию.
set -eu
cd "$(dirname "$0")/.."

fail() { echo "FAIL: $*" >&2; exit 1; }

RUSTFLAGS="-D warnings" cargo check -p hiawan-steerd --no-default-features >/dev/null ||
    fail "cargo check --no-default-features не прошёл"
RUSTFLAGS="-D warnings" cargo clippy -p hiawan-steerd --no-default-features -- -D warnings >/dev/null ||
    fail "clippy --no-default-features не прошёл"

printf '{"check":"nostd-steerd","mode":"no-default-features","ok":true}\n'
echo "OK: pure hiawan-steerd — no_std + alloc, без libc/сокетов" >&2
