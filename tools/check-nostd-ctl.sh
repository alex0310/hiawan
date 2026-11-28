#!/bin/sh
# §1/§3 ТЗ: pure-часть `hiawan-ctl` обязана собираться как `#![no_std] + alloc`.
# Модули upstream/warp (сокеты, файлы, ring/rustls) остаются за фичей std-io,
# рабочий CLI по-прежнему использует std.
set -eu
cd "$(dirname "$0")/.."

fail() { echo "FAIL: $*" >&2; exit 1; }

RUSTFLAGS="-D warnings" cargo check -p hiawan-ctl --no-default-features >/dev/null ||
    fail "cargo check --no-default-features не прошёл"
RUSTFLAGS="-D warnings" cargo clippy -p hiawan-ctl --no-default-features -- -D warnings >/dev/null ||
    fail "clippy --no-default-features не прошёл"

printf '{"check":"nostd-ctl","mode":"no-default-features","ok":true}\n'
echo "OK: pure hiawan-ctl — no_std + alloc, без std-IO/crypto" >&2
