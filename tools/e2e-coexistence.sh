#!/bin/sh
# §совместимость: воспроизводимый packet-level E2E hiawan + zapret/zapret2.
#
# Запускается НА ЦЕЛЕВОМ УСТРОЙСТВЕ (root, OpenWrt 25.12, kernel 6.12):
#   sh tools/e2e-coexistence.sh preflight
#   sh tools/e2e-coexistence.sh stale
#   sh tools/e2e-coexistence.sh cleanup   # УДАЛЯЕТ /etc/config/zapret2 при
#                                          # отсутствии пакета — делать бэкап,
#                                          # если конфигурация нужна
#   sh tools/e2e-coexistence.sh run
#
# Никаких паролей/токенов: SSH-доставка делается снаружи (scp/ssh), скрипт
# работает локально на роутере. FPTN access token не читается и не логируется.
#
# Архитектура (важно): hiawan получает пакеты НЕ через NFQUEUE, а через kmod
# netfilter-хуки PRE_ROUTING/LOCAL_OUT + Generic Netlink → hiawan-steerd.
# `queue num 0 bypass` в inet hiawan — запасной путь без userspace-слушателя.
# zapret2 обрабатывает пакеты через NFQUEUE 300/65300/65301 (nfqws2).
# Поэтому E2E проверяет прохождение ОДНОГО потока через оба пути.
#
# Переменные окружения:
#   HIAWAN_TARGET      внешний IPv4 для контролируемых TCP/443 (по ум. 1.1.1.1)
#   HIAWAN_FLOWS       число потоков (по ум. 12)
#   HIAWAN_APK         путь к zapret2 apk (по ум. /tmp/zapret2-1.0.1-r1.apk)
#   HIAWAN_LAN_CLIENT  IPv4 LAN-клиента для forwarded-замера (пусто = не ждать)
#   HIAWAN_WAIT        секунд ожидания forwarded-трафика (по ум. 20)
#   HIAWAN_METRICS     URL метрик (по ум. http://127.0.0.1:9842/metrics)
#   HIAWAN_CTL_SOCK    ctl-сокет (по ум. /run/hiawan/ctl.sock)
#   HIAWAN_BYPASS_BIT  бит bypass (по ум. 0x10000000)
#   HIAWAN_KEEP_ZAPRET2=1  не удалять zapret2 после run (по ум. удаляем)
set -u

TARGET="${HIAWAN_TARGET:-1.1.1.1}"
FLOWS="${HIAWAN_FLOWS:-12}"
APK="${HIAWAN_APK:-/tmp/zapret2-1.0.1-r1.apk}"
LAN_CLIENT="${HIAWAN_LAN_CLIENT:-}"
WAIT="${HIAWAN_WAIT:-20}"
METRICS="${HIAWAN_METRICS:-http://127.0.0.1:9842/metrics}"
CTL_SOCK="${HIAWAN_CTL_SOCK:-/run/hiawan/ctl.sock}"
BYPASS_BIT="${HIAWAN_BYPASS_BIT:-0x10000000}"
KEEP="${HIAWAN_KEEP_ZAPRET2:-0}"
TAG_LOCAL='hiawan-e2e-local'
TAG_FWD='hiawan-e2e-fwd'
STATE=/tmp/hiawan-e2e-state
CFG_BACKUP=/tmp/hiawan-e2e-zapret2-config.bak
CFG_WAS_PRESENT=0
Z2_TABLE_PRESENT=0
Z2_PKG_PRESENT=0
DM_OLD=''
DMP_OLD=''
FAILED=0

# Общие say/ok/fail/need — в e2e-common.sh; локальные врапперы сохраняют API.
. "$(dirname "$0")/e2e-common.sh"
say() { e2e_say "$@"; }
fail() { e2e_fail "$@"; }
ok() { e2e_ok "$@"; }

need() { e2e_need "$@"; }

metric() {
    # $1 — имя метрики. Сразу после apply ctl/metrics могут не ответить:
    # повторяем несколько раз, иначе возвращаем пустоту (проверяется is_num).
    name=$1
    i=0
    while [ "$i" -lt 5 ]; do
        v=$(wget -qO- "$METRICS" 2>/dev/null | sed -n "s/^$name //p" | head -n 1)
        [ -n "$v" ] && { printf '%s\n' "$v"; return 0; }
        i=$((i + 1))
        sleep 1
    done
    return 1
}

is_num() {
    case "${1:-}" in
        '' | *[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

need_nums() {
    # Каждая пара "имя=значение": пустое/нечисловое — FAIL, а не тихий PASS.
    for pair in "$@"; do
        val=${pair#*=}
        if ! is_num "$val"; then
            fail "метрика/счётчик ${pair%%=*} недоступен или не число ('$val')"
        fi
    done
}

nfq_seq() {
    # 8-е поле строки очереди 300 = id_sequence (счётчик поставленных пакетов).
    awk -v q="$1" '$1 == q { print $8; exit }' /proc/net/netfilter/nfnetlink_queue 2>/dev/null
}

counter_packets() {
    # Аргументы: family, table, chain, tag. Читаем packets у правила с tag.
    nft -a list chain "$1" "$2" "$3" 2>/dev/null |
        grep "$4" |
        sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | head -n 1
}

del_counters() {
    # Удаляем все правила с нашими комментариями из затронутых цепочек.
    for spec in \
        'inet hiawan output' \
        'inet hiawan prerouting' \
        'inet zapret2 predefrag' \
        'inet zapret2 postnat_hook' \
        'inet zapret2 prenat_hook'; do
        set -- $spec
        fam=$1 tbl=$2 chn=$3
        [ "$tbl" = zapret2 ] && [ "$Z2_TABLE_PRESENT" -eq 0 ] && continue
        handles=$(nft -a list chain "$fam" "$tbl" "$chn" 2>/dev/null |
            grep -E "$TAG_LOCAL|$TAG_FWD" |
            sed -n 's/.*# handle \([0-9]*\).*/\1/p')
        for h in $handles; do
            nft delete rule "$fam" "$tbl" "$chn" handle "$h" 2>/dev/null || true
        done
    done
}

add_counters() {
    # LOCAL_OUT-путь: матч по daddr (после SNAT daddr не меняется).
    nft insert rule inet hiawan output \
        ip daddr "$TARGET" tcp dport 443 counter comment "$TAG_LOCAL" || return 1
    nft insert rule inet zapret2 predefrag \
        ip daddr "$TARGET" tcp dport 443 counter comment "$TAG_LOCAL" || return 1
    nft insert rule inet zapret2 postnat_hook \
        ip daddr "$TARGET" tcp dport 443 counter comment "$TAG_LOCAL" || return 1
    # Forwarded-путь: матч по saddr LAN-клиента (в postrouting после SNAT
    # saddr уже WAN, поэтому смотрим prerouting/prenat_hook).
    if [ -n "$LAN_CLIENT" ]; then
        nft insert rule inet hiawan prerouting \
            ip saddr "$LAN_CLIENT" tcp dport 443 counter comment "$TAG_FWD" || return 1
        nft insert rule inet zapret2 prenat_hook \
            ip saddr "$LAN_CLIENT" tcp dport 443 counter comment "$TAG_FWD" || return 1
    fi
}

gen_traffic() {
    # Управляемый генератор: N коротких TCP/443 потоков с роутера.
    # ncat ставится вместе с zapret2; fallback — wget.
    i=0
    while [ "$i" -lt "$1" ]; do
        if command -v ncat >/dev/null 2>&1; then
            printf 'GET / HTTP/1.0\r\nHost: %s\r\n\r\n' "$TARGET" |
                ncat -w 1 "$TARGET" 443 >/dev/null 2>&1 || true
        else
            wget -q -T 2 -O /dev/null "https://$TARGET/" >/dev/null 2>&1 || true
        fi
        i=$((i + 1))
    done
}

reachable() {
    wget -q -T 3 -O /dev/null "http://$TARGET/" >/dev/null 2>&1
}

apply_ok() {
    hiawan-ctl apply 2>/dev/null | grep -q '"ok":true'
}

log_has_fail_open() {
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"get_logs","params":{"min_level":1,"limit":80}}' |
        socat - "UNIX-CONNECT:$CTL_SOCK" 2>/dev/null | grep -q 'fail-open'
}

save_state() {
    DM_OLD=$(uci -q get zapret2.main.desync_mark || true)
    DMP_OLD=$(uci -q get zapret2.main.desync_mark_postnat || true)
    apk info -e zapret2 >/dev/null 2>&1 && Z2_PKG_PRESENT=1 || Z2_PKG_PRESENT=0
    nft list table inet zapret2 >/dev/null 2>&1 && Z2_TABLE_PRESENT=1 || Z2_TABLE_PRESENT=0
    CFG_WAS_PRESENT=0
    if [ -f /etc/config/zapret2 ]; then
        cp /etc/config/zapret2 "$CFG_BACKUP"
        CFG_WAS_PRESENT=1
    fi
    {
        say "DM_OLD=$DM_OLD"
        say "DMP_OLD=$DMP_OLD"
        say "Z2_PKG_PRESENT=$Z2_PKG_PRESENT"
        say "Z2_TABLE_PRESENT=$Z2_TABLE_PRESENT"
        say "CFG_WAS_PRESENT=$CFG_WAS_PRESENT"
    } >"$STATE"
}

restore_state() {
    [ -f "$STATE" ] || return 0
    # Не подгружаем Z2_* из state: он снят ДО установки zapret2 и перезаписал бы
    # актуальное значение, из-за чего del_counters пропустил бы zapret2-цепочки.
    # shellcheck disable=SC1090
    . "$STATE"
    apk info -e zapret2 >/dev/null 2>&1 && Z2_PKG_PRESENT=1 || Z2_PKG_PRESENT=0
    nft list table inet zapret2 >/dev/null 2>&1 && Z2_TABLE_PRESENT=1 || Z2_TABLE_PRESENT=0
    del_counters || true
    if [ "$KEEP" != 1 ]; then
        /etc/init.d/zapret2 stop >/dev/null 2>&1 || true
        /etc/init.d/zapret2 disable >/dev/null 2>&1 || true
        apk del zapret2 >/dev/null 2>&1 || true
        nft delete table inet zapret2 >/dev/null 2>&1 || true
        # Возвращаем конфигурацию ровно в исходное состояние: apk add создаёт
        # /etc/config/zapret2 заново, поэтому если его не было — удаляем.
        if [ "$CFG_WAS_PRESENT" -eq 1 ] && [ -f "$CFG_BACKUP" ]; then
            cp "$CFG_BACKUP" /etc/config/zapret2
        else
            rm -f /etc/config/zapret2 /etc/config/zapret2.apk-new
        fi
    fi
    # desync_mark ВСЕГДА возвращаем к безопасному значению, даже если до теста
    # опции не было (DM_OLD пуст): иначе конфликтное 0x10000000 остаётся в UCI
    # и следующий запуск стартует уже с coexistence_conflict=1.
    if [ -f /etc/config/zapret2 ]; then
        uci set zapret2.main.desync_mark="${DM_OLD:-0x40000000}" 2>/dev/null || true
        uci set zapret2.main.desync_mark_postnat="${DMP_OLD:-0x20000000}" 2>/dev/null || true
        uci commit zapret2 2>/dev/null || true
    fi
    # apply строго ПОСЛЕ всех изменений UCI/правил — только так метрика
    # coexistence_conflict гарантированно пересчитывается в 0.
    apply_ok || true
    rm -f "$CFG_BACKUP" "$STATE"
}

trap_cleanup() {
    rc=$?
    restore_state
    exit "$rc"
}

preflight() {
    need nft uci apk wget conntrack socat hiawan-ctl
    [ "$(id -u)" = 0 ] || { say 'FAIL: нужен root'; exit 1; }
    /etc/init.d/hiawan status 2>/dev/null | grep -q running ||
        { say 'FAIL: hiawan не running'; exit 1; }
    lsmod 2>/dev/null | grep -q '^hiawan ' ||
        { say 'FAIL: kmod-hiawan не загружен'; exit 1; }
    [ -S "$CTL_SOCK" ] || { say "FAIL: нет $CTL_SOCK"; exit 1; }
    [ -n "$(metric hiawan_verdicts_total)" ] ||
        { say 'FAIL: /metrics недоступны'; exit 1; }
    ok 'preflight: root, nft/uci/apk/wget/conntrack/socat, hiawan running, kmod, ctl.sock, metrics'
}

stale_report() {
    pkg=0 init=0 table=0 cfg=0 proc=0
    apk info -e zapret2 >/dev/null 2>&1 && pkg=1
    [ -x /etc/init.d/zapret2 ] && init=1
    nft list table inet zapret2 >/dev/null 2>&1 && table=1
    # Проверяем ФАЙЛ конфигурации, а не `uci show zapret2`: после
    # `uci delete zapret2.main` в /etc/config/zapret2 остаются секции
    # list_*/blob_*, созданные post-install — это тоже мусор.
    { [ -f /etc/config/zapret2 ] || [ -f /etc/config/zapret2.apk-new ]; } && cfg=1
    ps w 2>/dev/null | grep -q '[n]fqws2' && proc=1
    say "zapret2 pkg=$pkg init=$init nft_table=$table config_file=$cfg nfqws2=$proc"
    if [ "$pkg" -eq 0 ] && { [ "$table" -eq 1 ] || [ "$cfg" -eq 1 ] || [ "$init" -eq 1 ]; }; then
        say 'STALE: zapret2 удалён, но остались артефакты:'
        [ "$table" -eq 1 ] && say '  nft delete table inet zapret2'
        [ "$cfg" -eq 1 ] && say '  rm -f /etc/config/zapret2 /etc/config/zapret2.apk-new'
        [ "$init" -eq 1 ] && say '  rm -f /etc/init.d/zapret2'
        say '  (запустите: sh tools/e2e-coexistence.sh cleanup)'
        return 1
    fi
    ok 'осиротевших артефактов zapret2 нет'
    return 0
}

cleanup_stale() {
    if apk info -e zapret2 >/dev/null 2>&1; then
        say 'SKIP: zapret2 установлен — не трогаем живую конфигурацию'
        return 0
    fi
    nft delete table inet zapret2 >/dev/null 2>&1 && ok 'удалена table inet zapret2' || true
    if [ -f /etc/config/zapret2 ] || [ -f /etc/config/zapret2.apk-new ]; then
        say 'WARN: удаляю осиротевшую конфигурацию zapret2 (пакет не установлен)'
        rm -f /etc/config/zapret2 /etc/config/zapret2.apk-new
        ok 'удалён /etc/config/zapret2 (и .apk-new)'
    else
        ok '/etc/config/zapret2 отсутствует'
    fi
    [ -x /etc/init.d/zapret2 ] && { rm -f /etc/init.d/zapret2; ok 'удалён /etc/init.d/zapret2'; } || true
    apply_ok && ok 'hiawan-ctl apply после cleanup' || fail 'hiawan-ctl apply'
}

install_zapret2() {
    if apk info -e zapret2 >/dev/null 2>&1; then
        ok 'zapret2 уже установлен'
    else
        [ -f "$APK" ] || { say "FAIL: нет apk '$APK' (HIAWAN_APK=...)"; exit 1; }
        apk add --allow-untrusted --force-overwrite "$APK" >/dev/null 2>&1 ||
            { say 'FAIL: apk add zapret2'; exit 1; }
        ok 'zapret2 установлен'
    fi
    /etc/init.d/zapret2 start >/dev/null 2>&1 || true
    i=0
    while [ "$i" -lt 20 ]; do
        nft list table inet zapret2 >/dev/null 2>&1 && break
        sleep 1
        i=$((i + 1))
    done
    nft list table inet zapret2 >/dev/null 2>&1 ||
        { say 'FAIL: table inet zapret2 не появилась'; exit 1; }
    Z2_TABLE_PRESENT=1
    /etc/init.d/zapret2 status 2>/dev/null | grep -q running ||
        { say 'FAIL: zapret2 не running'; exit 1; }
    # Нормализация грязного старта: если предыдущий прогон оставил конфликтную
    # метку в UCI, сбрасываем на дефолты zapret2 до первого замера.
    uci set zapret2.main.desync_mark=0x40000000
    uci set zapret2.main.desync_mark_postnat=0x20000000
    uci commit zapret2
    apply_ok || { say 'FAIL: apply после нормализации меток'; exit 1; }
    ok 'table inet zapret2 и сервис готовы, метки нормализованы'
}

run_e2e() {
    preflight
    save_state
    # Один cleanup на выходе: INT/TERM просто завершают, trap 0 убирает состояние.
    trap trap_cleanup 0
    trap 'exit 130' INT
    trap 'exit 143' TERM
    install_zapret2

    v0=$(metric hiawan_verdicts_total)
    d0=$(metric hiawan_dpi_hits_total)
    n0=$(nfq_seq 300)
    need_nums "verdicts=$v0" "dpi=$d0" "nfq300=$n0"
    [ "$FAILED" -eq 0 ] || { say 'baseline не снят'; exit 1; }
    say "baseline: verdicts=$v0 dpi=$d0 nfq300=$n0"

    add_counters || { fail 'не удалось добавить counter-правила'; exit 1; }
    gen_traffic "$FLOWS"

    h_out=$(counter_packets inet hiawan output "$TAG_LOCAL")
    z_post=$(counter_packets inet zapret2 postnat_hook "$TAG_LOCAL")
    v1=$(metric hiawan_verdicts_total)
    n1=$(nfq_seq 300)
    c1=$(metric hiawan_coexistence_conflict)
    need_nums "verdicts=$v1" "nfq300=$n1" "conflict=$c1" "hiawan_output=${h_out:-}" "zapret2_postnat=${z_post:-}"
    [ "$FAILED" -eq 0 ] || { say 'замер после трафика не снят'; exit 1; }
    say "после трафика: hiawan_output=$h_out zapret2_postnat=$z_post verdicts=$v1 nfq300=$n1 conflict=$c1"

    [ -n "$h_out" ] && [ "$h_out" -gt 0 ] && ok 'inet hiawan output увидел пакеты' || fail 'inet hiawan output = 0'
    [ -n "$z_post" ] && [ "$z_post" -gt 0 ] && ok 'inet zapret2 postnat_hook увидел пакеты' || fail 'inet zapret2 postnat_hook = 0'
    [ "$v1" -gt "$v0" ] && ok 'hiawan_verdicts_total вырос (kmod/genl путь)' || fail 'verdicts не выросли'
    [ -n "$n1" ] && [ -n "$n0" ] && [ "$n1" -gt "$n0" ] && ok 'NFQUEUE 300 вырос (nfqws2 путь)' || fail 'NFQUEUE 300 не вырос'
    [ "$c1" = 0 ] && ok 'coexistence_conflict=0 на default-метках zapret2' || fail "coexistence_conflict=$c1"
    reachable && ok 'связность сохранена' || fail 'wget не смог достучаться до цели'

    # Проверяем сосуществование битов в conntrack: zapret2 0x40000000 + hiawan 0x10000000.
    marks=$(conntrack -L 2>/dev/null | grep "dst=$TARGET " | sed -n 's/.*mark=\([0-9]*\).*/\1/p' | sort -u | head -n 5)
    say "conntrack marks для $TARGET: ${marks:-нет}"
    case "$marks" in
        *1358954496*) ok 'mark 0x51000000: zapret2 desync + hiawan bypass + inspect сосуществуют' ;;
        *) say "INFO: точная метка 0x51000000 не встретилась (поток мог уже уйти из conntrack)" ;;
    esac

    # Forwarded-путь: только если задан управляемый/наблюдаемый LAN-клиент.
    if [ -n "$LAN_CLIENT" ]; then
        say "ожидание ${WAIT}s forwarded-трафика от $LAN_CLIENT ..."
        sleep "$WAIT"
        h_pre=$(counter_packets inet hiawan prerouting "$TAG_FWD")
        z_pre=$(counter_packets inet zapret2 prenat_hook "$TAG_FWD")
        need_nums "hiawan_prerouting=${h_pre:-}" "zapret2_prenat=${z_pre:-}"
        [ "$FAILED" -eq 0 ] || { say 'forwarded-замер не снят'; exit 1; }
        say "forwarded: hiawan_prerouting=$h_pre zapret2_prenat=$z_pre"
        [ -n "$h_pre" ] && [ "$h_pre" -gt 0 ] && ok 'inet hiawan prerouting увидел forwarded' || fail 'prerouting = 0'
        [ -n "$z_pre" ] && [ "$z_pre" -gt 0 ] && ok 'inet zapret2 prenat_hook увидел forwarded' || fail 'prenat_hook = 0'
    else
        say 'INFO: forwarded-замер пропущен (HIAWAN_LAN_CLIENT не задан)'
    fi

    # Искусственный конфликт меток → fail-open.
    uci set zapret2.main.desync_mark="$BYPASS_BIT"
    uci commit zapret2
    apply_ok || fail 'apply при конфликте'
    d2=$(metric hiawan_dpi_hits_total)
    n2=$(nfq_seq 300)
    need_nums "dpi=$d2" "nfq300=$n2"
    [ "$FAILED" -eq 0 ] || { say 'замер перед fail-open не снят'; exit 1; }
    gen_traffic "$FLOWS"
    c2=$(metric hiawan_coexistence_conflict)
    d3=$(metric hiawan_dpi_hits_total)
    n3=$(nfq_seq 300)
    need_nums "conflict=$c2" "dpi=$d3" "nfq300=$n3"
    [ "$FAILED" -eq 0 ] || { say 'замер fail-open не снят'; exit 1; }
    say "fail-open: conflict=$c2 dpi $d2→$d3 nfq300 $n2→$n3"
    [ "$c2" = 1 ] && ok 'coexistence_conflict=1' || fail "conflict=$c2"
    [ "$d3" -eq "$d2" ] && ok 'dpi_hits не вырос (DPI/tunnel подавлены)' ||
        say "INFO: dpi_hits +$((d3 - d2)) (фоновый трафик LAN возможен)"
    [ "$n3" -gt "$n2" ] && ok 'zapret2 NFQUEUE продолжает работать при fail-open' || fail 'NFQUEUE 300 встал'
    reachable && ok 'связность при fail-open сохранена' || fail 'дроп при fail-open'
    log_has_fail_open && ok 'get_logs содержит fail-open warning' || fail 'нет fail-open в get_logs'

    restore_state
    trap - 0 INT TERM
    rm -f "$STATE"

    say '=== финальное состояние ==='
    wget -qO- "$METRICS" 2>/dev/null | grep -E 'coexistence|verdicts_total' || true
    stale_report || true

    if [ "$FAILED" -eq 0 ]; then
        ok 'E2E COEXISTENCE: PASS'
    else
        say 'E2E COEXISTENCE: FAIL'
    fi
    exit "$FAILED"
}

usage() {
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}

case "${1:-}" in
    preflight) preflight ;;
    stale) stale_report ;;
    cleanup) cleanup_stale ;;
    run) run_e2e ;;
    *) usage; exit 2 ;;
esac
