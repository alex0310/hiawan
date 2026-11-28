#!/bin/sh
# Общие примитивы E2E-харнессов на целевом устройстве.
# Вызывающий скрипт объявляет FAILED=0 и set -u до подключения.

e2e_say() { printf '%s\n' "$*"; }
e2e_ok() { e2e_say "OK: $*"; }
e2e_fail() { e2e_say "FAIL: $*"; FAILED=1; }

e2e_need() {
    command -v "$1" >/dev/null 2>&1 || {
        e2e_fail "не найдена утилита '$1'"
        exit 1
    }
}
