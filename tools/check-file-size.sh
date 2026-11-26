#!/bin/sh
# §17: жёсткий порог 500 строк на .rs-файл, целевой диапазон 300–500.
set -eu
cd "$(dirname "$0")/.."
MAX=500
TARGET_MIN=300
fail=0
for f in $(find crates plugins -type f -name '*.rs' | sort); do
    n=$(wc -l < "$f" | tr -d ' ')
    if [ "$n" -gt "$MAX" ]; then
        echo "FAIL $f: $n строк > $MAX — требуется декомпозиция по ответственности"
        fail=1
    elif [ "$n" -lt "$TARGET_MIN" ]; then
        echo "INFO $f: $n строк (ниже целевого диапазона $TARGET_MIN–$MAX, это нормально для узкого модуля)"
    fi
done
[ "$fail" -eq 0 ] && echo "OK: все .rs-файлы ≤ $MAX строк"
exit "$fail"
