#!/bin/sh
# §17 / §25: покрытие кода. Два gate'а, ни один не ослаблен:
#  1) весь workspace: 100% функций (правило §17 «все функции покрыты тестами»);
#  2) hiawan-core: --fail-under-lines 85 + lcov.info для CI (задача §25).
# HTML-отчёт для локальной разработки: tools/coverage-html.sh.
set -eu
cd "$(dirname "$0")/.."
if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
    echo "FAIL: cargo-llvm-cov не установлен."
    echo "      Установка: rustup component add llvm-tools-preview && cargo install cargo-llvm-cov --locked"
    exit 1
fi

echo "--- gate 1: 100% функций по workspace ---"
cargo llvm-cov --workspace --all-targets --fail-under-functions 100 --summary-only

echo "--- gate 2: hiawan-core >= 85% строк + lcov.info ---"
# Без --summary-only: он урезает lcov до сводки (FNF/LF) без построчных DA: записей.
cargo llvm-cov --package hiawan-core --all-features --lcov --output-path lcov.info --fail-under-lines 85
test -s lcov.info
grep -q '^DA:' lcov.info || { echo "FAIL: lcov.info без построчных DA: записей"; exit 1; }
echo "OK: lcov.info записан (построчные данные есть)"
