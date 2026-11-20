#!/bin/sh
# §19: C-заголовок для опциональных kmod-* должен совпадать с Rust-константами
# и проходить unit-тесты. Сборка без предупреждений (-Werror).
set -eu
cd "$(dirname "$0")/.."
OUT="${TMPDIR:-/tmp/opencode}/hiawan-mark-c-test"
cc -std=c11 -Wall -Wextra -Werror -Iinclude -o "$OUT" tests/c/test_hiawan_mark.c
"$OUT"
