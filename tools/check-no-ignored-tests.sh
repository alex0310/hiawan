#!/bin/sh
# §17: запрет ослабления проверок — игнорируемые тесты и подавленные warning'и.
set -eu
cd "$(dirname "$0")/.."
PATTERN='#\[ignore\]|#!?\[allow\(warnings\)\]|allow\(clippy::all\)|#\[cfg\(FALSE\)\]'
if grep -rnE "$PATTERN" crates --include='*.rs'; then
    echo "FAIL: найдены игнорируемые тесты или подавленные предупреждения"
    exit 1
fi
echo "OK: игнорируемых тестов и подавленных warning'ов нет"
