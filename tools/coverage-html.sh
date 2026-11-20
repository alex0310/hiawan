#!/bin/sh
# Локальный HTML-отчёт покрытия hiawan-core (§26).
set -eu
cd "$(dirname "$0")/.."
cargo llvm-cov --package hiawan-core --all-features --html --output-dir target/llvm-cov/html
echo "OK: target/llvm-cov/html/index.html"
