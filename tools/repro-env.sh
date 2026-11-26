#!/bin/sh
# Общее окружение воспроизводимых сборок (§12 ТЗ).
# Подключать: . tools/repro-env.sh  — до вызова cargo/make/tar.
# Эпоха фиксируется из последнего коммита и может быть переопределена снаружи.
REPO_FOR_EPOCH=${HIAWAN_SRC:-.}
: "${SOURCE_DATE_EPOCH:=$(git -C "$REPO_FOR_EPOCH" log -1 --format=%ct 2>/dev/null || echo 1)}"
[ -n "$SOURCE_DATE_EPOCH" ] || SOURCE_DATE_EPOCH=1
export SOURCE_DATE_EPOCH
export CARGO_INCREMENTAL=0
export TZ=UTC
export LC_ALL=C
