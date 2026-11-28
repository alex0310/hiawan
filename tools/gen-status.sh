#!/bin/sh
# Сгенерировать STATUS.md — машинный снимок состояния без ручного обновления.
# Файл intentionally не коммитится (см. .gitignore): это локальный/CI-отчёт.
set -eu
cd "$(dirname "$0")/.."

OUT=STATUS.md
date_utc=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
head_sha=$(git rev-parse --short HEAD)
remote_sha=$(git rev-parse --short refs/remotes/origin/main 2>/dev/null || echo '?')
branch=$(git rev-parse --abbrev-ref HEAD)
dirty=$(git status --short | wc -l | tr -d ' ')

{
    echo "# STATUS — сгенерирован tools/gen-status.sh"
    echo
    echo "- generated: $date_utc"
    echo "- branch: $branch"
    echo "- HEAD: $head_sha"
    echo "- origin/main: $remote_sha"
    if [ "$dirty" = 0 ]; then
        echo "- working tree: clean"
    else
        echo "- working tree: $dirty изменённых файлов (см. git status)"
    fi
    if [ -s lcov.info ]; then
        coverage=$(awk -F: '
            /^LF:/ { lf += $2 }
            /^LH:/ { lh += $2 }
            /^FNF:/ { fnf += $2 }
            /^FNH:/ { fnh += $2 }
            END {
                if (lf > 0) printf "%d/%d (%.2f%%)", lh, lf, 100 * lh / lf
                else printf "n/a"
                printf " lines; %d/%d functions", fnh, fnf
            }
        ' lcov.info)
        echo "- hiawan-core coverage (lcov.info): $coverage"
    else
        echo "- hiawan-core coverage: нет lcov.info (запустите tools/check-coverage.sh)"
    fi
    echo
    echo "Истина о состоянии — git log / git status; живой план — PLAN.md."
} >"$OUT"

echo "OK: $OUT обновлён (HEAD=$head_sha, dirty=$dirty)" >&2
