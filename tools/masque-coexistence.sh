#!/bin/sh
# Воспроизводимый E2E «MASQUE + zapret2» на целевом устройстве (root, OpenWrt 25.12).
#
#   sh tools/masque-coexistence.sh preflight
#   sh tools/masque-coexistence.sh run
#   sh tools/masque-coexistence.sh stale
#   sh tools/masque-coexistence.sh cleanup
#
# Что проверяется:
#   1) zapret2 поднимает table inet zapret2 и NFQUEUE, видит TCP/443,
#      ставит desync_mark=0x40000000 в conntrack;
#   2) MASQUE enroll → probe → TUN → /cdn-cgi/trace (warp=on);
#   3) биты не конфликтуют: 0x40000000 (zapret2) & 0x8000 (QUIC SO_MARK) == 0,
#      а также 0x40000000 & 0x10000000 (bypass hiawan) == 0.
#
# НЕ делается: ip rule, fw4-зоны, table inet hiawan, установка hiawan-steerd
# и `warp masque up --apply`. Это минимальный обратимый тест: TUN + host-route
# на 1.1.1.1/1.0.0.1 и временный zapret2. Полный system-mode требует отдельного
# согласия и делается через `warp masque up --apply`.
#
# Переменные:
#   HIAWAN_CTL / HIAWAN_MASQUE  пути к статическим бинарникам (по умолчанию
#                               /tmp/hiawan-e2e-bin/...)
#   HIAWAN_APK                  zapret2 apk (по умолчанию /tmp/zapret2-1.0.1-r1.apk)
#   HIAWAN_TARGET               цель для zapret2-трафика (по умолчанию 1.1.1.1)
#   HIAWAN_Z2_QUEUE             номер NFQUEUE zapret2 (по умолчанию 300)
#   HIAWAN_FLOWS                число TCP/443 потоков (по умолчанию 8)
#   HIAWAN_TIMEOUT              таймаут probe (по умолчанию 10)
#   HIAWAN_KEEP_ZAPRET2=1       не удалять zapret2 после run
#
# Секреты enrollment живут в /tmp/hiawan-masque-coex 0700, не печатаются и
# удаляются в trap. Никаких токенов в state-файле и в журнале.
set -u

CTL="${HIAWAN_CTL:-/tmp/hiawan-e2e-bin/hiawan-ctl}"
MQ="${HIAWAN_MASQUE:-/tmp/hiawan-e2e-bin/hiawan-masque}"
APK="${HIAWAN_APK:-/tmp/zapret2-1.0.1-r1.apk}"
TARGET="${HIAWAN_TARGET:-1.1.1.1}"
QUEUE="${HIAWAN_Z2_QUEUE:-300}"
FLOWS="${HIAWAN_FLOWS:-8}"
TIMEOUT="${HIAWAN_TIMEOUT:-10}"
DEV="${HIAWAN_MASQUE_DEV:-hiawan-masque0}"
KEEP="${HIAWAN_KEEP_ZAPRET2:-0}"

WORK=/tmp/hiawan-masque-coex
STATE=/tmp/hiawan-masque-coex.state
CFG_BACKUP=/tmp/hiawan-masque-coex-zapret2.bak
TAG=hiawan-masque-coex

Z2_INSTALLED=0
Z2_WAS=0
Z2_TABLE=0
TUN_PKG_PRESENT=0
TUN_NODE_WAS=0
CFG_WAS=0
DM_OLD=
DMP_OLD=
ROUTE_ADDED=0
PID=
FAILED=0

# Общие say/ok/fail/need — в e2e-common.sh; локальные врапперы сохраняют API.
. "$(dirname "$0")/e2e-common.sh"
say() { e2e_say "$@"; }
ok() { e2e_ok "$@"; }
fail() { e2e_fail "$@"; }

need() { e2e_need "$@"; }

save_state() {
    Z2_INSTALLED=0
    apk info -e zapret2 >/dev/null 2>&1 && Z2_INSTALLED=1
    Z2_WAS=$Z2_INSTALLED
    Z2_TABLE=0
    nft list table inet zapret2 >/dev/null 2>&1 && Z2_TABLE=1
    CFG_WAS=0
    [ -f /etc/config/zapret2 ] && { cp /etc/config/zapret2 "$CFG_BACKUP"; CFG_WAS=1; }
    DM_OLD=$(uci -q get zapret2.main.desync_mark 2>/dev/null || true)
    DMP_OLD=$(uci -q get zapret2.main.desync_mark_postnat 2>/dev/null || true)
    TUN_PKG_PRESENT=0
    apk info -e kmod-tun >/dev/null 2>&1 && TUN_PKG_PRESENT=1
    TUN_NODE_WAS=0
    [ -c /dev/net/tun ] && TUN_NODE_WAS=1
    {
        say "Z2_WAS=$Z2_WAS"
        say "Z2_TABLE=$Z2_TABLE"
        say "TUN_PKG_PRESENT=$TUN_PKG_PRESENT"
        say "TUN_NODE_WAS=$TUN_NODE_WAS"
        say "CFG_WAS=$CFG_WAS"
        say "DM_OLD=$DM_OLD"
        say "DMP_OLD=$DMP_OLD"
    } >"$STATE"
}

load_state() {
    [ -f "$STATE" ] || return 1
    # shellcheck disable=SC1090
    . "$STATE"
    # Пакет/таблица могли измениться уже после снятия state — перечитываем.
    Z2_INSTALLED=0
    apk info -e zapret2 >/dev/null 2>&1 && Z2_INSTALLED=1
    Z2_TABLE=0
    nft list table inet zapret2 >/dev/null 2>&1 && Z2_TABLE=1
    return 0
}

del_counters() {
    [ "$Z2_TABLE" -eq 1 ] || return 0
    handles=$(nft -a list chain inet zapret2 postnat_hook 2>/dev/null |
        grep "$TAG" | sed -n 's/.*# handle \([0-9]*\).*/\1/p')
    for h in $handles; do
        nft delete rule inet zapret2 postnat_hook handle "$h" 2>/dev/null || true
    done
}

nfq_seq() {
    awk -v q="$QUEUE" 'NR > 1 && $1 == q { print $8; exit }' \
        /proc/net/netfilter/nfnetlink_queue 2>/dev/null
}

counter_packets() {
    nft -a list chain inet zapret2 postnat_hook 2>/dev/null |
        grep "$TAG" | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' | head -n 1
}

conn_marks() {
    if command -v conntrack >/dev/null 2>&1; then
        conntrack -L 2>/dev/null | grep "dst=$TARGET " |
            sed -n 's/.*mark=\([0-9]*\).*/\1/p'
    else
        grep "dst=$TARGET " /proc/net/nf_conntrack 2>/dev/null |
            sed -n 's/.*mark=\([0-9]*\).*/\1/p'
    fi
}

gen_traffic() {
    i=0
    while [ "$i" -lt "$FLOWS" ]; do
        if command -v ncat >/dev/null 2>&1; then
            printf 'GET / HTTP/1.0\r\nHost: %s\r\n\r\n' "$TARGET" |
                ncat -w 1 "$TARGET" 443 >/dev/null 2>&1 || true
        else
            wget -q -T 2 -O /dev/null "https://$TARGET/" >/dev/null 2>&1 || true
        fi
        i=$((i + 1))
    done
}

stop_tun() {
    if [ -n "$PID" ]; then
        kill "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
        PID=
    fi
    [ "$ROUTE_ADDED" -eq 1 ] || return 0
    ip route del 1.1.1.1/32 dev "$DEV" 2>/dev/null || true
    ip route del 1.0.0.1/32 dev "$DEV" 2>/dev/null || true
    ROUTE_ADDED=0
    ip link del dev "$DEV" 2>/dev/null || true
}

restore_state() {
    load_state || return 0
    stop_tun
    del_counters
    if [ "$KEEP" != 1 ]; then
        /etc/init.d/zapret2 stop >/dev/null 2>&1 || true
        /etc/init.d/zapret2 disable >/dev/null 2>&1 || true
        killall nfqws2 2>/dev/null || true
        if [ "$Z2_WAS" -eq 0 ]; then
            if ! apk del zapret2 >/dev/null 2>&1; then
                say 'WARN: apk del zapret2 не удался, повторяем после stop/killall'
                sleep 1
                apk del zapret2 >/dev/null 2>&1 || true
            fi
            sleep 1
            nft delete table inet zapret2 >/dev/null 2>&1 || true
            if [ "$CFG_WAS" -eq 1 ] && [ -f "$CFG_BACKUP" ]; then
                cp "$CFG_BACKUP" /etc/config/zapret2
            else
                rm -f /etc/config/zapret2 /etc/config/zapret2.apk-new
            fi
        fi
    fi
    if [ -f /etc/config/zapret2 ]; then
        uci set zapret2.main.desync_mark="${DM_OLD:-0x40000000}"
        uci set zapret2.main.desync_mark_postnat="${DMP_OLD:-0x20000000}"
        uci commit zapret2
    fi
    if [ "$TUN_PKG_PRESENT" -eq 0 ]; then
        apk del kmod-tun >/dev/null 2>&1 || true
        [ "$TUN_NODE_WAS" -eq 0 ] && rm -f /dev/net/tun
    fi
    rm -f "$CFG_BACKUP"
    rm -rf "$WORK"
}

on_exit() {
    rc=$?
    restore_state || true
    rm -f "$STATE"
    exit "$rc"
}

preflight() {
    need nft uci apk ip awk sed grep wget mkdir mktemp mknod
    [ "$(id -u)" = 0 ] || { say 'FAIL: нужен root'; exit 1; }
    [ -x "$CTL" ] || { say "FAIL: нет $CTL"; exit 1; }
    [ -x "$MQ" ] || { say "FAIL: нет $MQ"; exit 1; }
    # На armsr-образе kmod-tun и узел /dev/net/tun могут отсутствовать.
    # Ставим временно, состояние до теста уже сохранено в save_state.
    if ! grep -q ' tun$' /proc/misc 2>/dev/null; then
        if [ "$TUN_PKG_PRESENT" -eq 0 ]; then
            apk add kmod-tun >/dev/null 2>&1 ||
                { say 'FAIL: apk add kmod-tun'; exit 1; }
            ok 'kmod-tun установлен временно'
        fi
    fi
    if [ ! -c /dev/net/tun ]; then
        mkdir -p /dev/net
        mknod /dev/net/tun c 10 200 2>/dev/null || true
    fi
    grep -q ' tun$' /proc/misc 2>/dev/null || { say 'FAIL: drv tun не зарегистрирован'; exit 1; }
    [ -c /dev/net/tun ] || { say 'FAIL: нет /dev/net/tun'; exit 1; }
    nft list table inet fw4 >/dev/null 2>&1 ||
        { say 'FAIL: нет table inet fw4'; exit 1; }
    ip link show dev "$DEV" >/dev/null 2>&1 &&
        { say "FAIL: $DEV уже существует (cleanup?)"; exit 1; }
    ip -4 route show default | grep -q 'dev ' ||
        { say 'FAIL: нет IPv4 default route'; exit 1; }
    ok 'preflight: root, инструменты, fw4, default route, TUN свободен'
}

stale_report() {
    pkg=0 table=0 cfg=0 proc=0
    apk info -e zapret2 >/dev/null 2>&1 && pkg=1
    nft list table inet zapret2 >/dev/null 2>&1 && table=1
    [ -f /etc/config/zapret2 ] || [ -f /etc/config/zapret2.apk-new ] && cfg=1
    ps w 2>/dev/null | grep -q '[n]fqws2' && proc=1
    say "zapret2 pkg=$pkg nft_table=$table config_file=$cfg nfqws2=$proc"
    if [ "$pkg" -eq 0 ] && { [ "$table" -eq 1 ] || [ "$cfg" -eq 1 ] || [ "$proc" -eq 1 ]; }; then
        say 'STALE: zapret2 удалён, но остались артефакты (cleanup)'
        return 1
    fi
    return 0
}

install_zapret2() {
    if apk info -e zapret2 >/dev/null 2>&1; then
        ok 'zapret2 уже установлен'
    else
        [ -f "$APK" ] || { say "FAIL: нет $APK (HIAWAN_APK=...)"; exit 1; }
        apk add --allow-untrusted --force-overwrite "$APK" >/dev/null 2>&1 ||
            { say 'FAIL: apk add zapret2'; exit 1; }
        ok 'zapret2 установлен временно'
    fi
    /etc/init.d/zapret2 start >/dev/null 2>&1 || true
    i=0
    while [ "$i" -lt 20 ]; do
        nft list table inet zapret2 >/dev/null 2>&1 && break
        i=$((i + 1))
        sleep 1
    done
    nft list table inet zapret2 >/dev/null 2>&1 ||
        { say 'FAIL: table inet zapret2 не появилась'; exit 1; }
    uci set zapret2.main.desync_mark=0x40000000
    uci set zapret2.main.desync_mark_postnat=0x20000000
    uci commit zapret2
    Z2_TABLE=1
    ok 'zapret2 table/NFQUEUE готов, desync_mark=0x40000000'
}

zapret_phase() {
    n0=$(nfq_seq)
    [ -n "$n0" ] || { say 'FAIL: NFQUEUE нечитаем'; return 1; }
    nft insert rule inet zapret2 postnat_hook \
        ip daddr "$TARGET" tcp dport 443 counter comment "$TAG" ||
        { say 'FAIL: не удалось поставить counter'; return 1; }
    gen_traffic
    n1=$(nfq_seq)
    h1=$(counter_packets)
    say "zapret2: nfq$QUEUE $n0→$n1 postnat_counter=${h1:-нет}"
    [ -n "$n1" ] && [ "$n1" -gt "$n0" ] && ok 'NFQUEUE zapret2 вырос' ||
        { fail 'NFQUEUE zapret2 не вырос'; return 1; }
    [ -n "$h1" ] && [ "$h1" -gt 0 ] && ok 'zapret2 увидел TCP/443' ||
        { fail 'counter zapret2 = 0'; return 1; }
    marks=$(conn_marks | sort -u | head -n 5)
    say "conntrack marks: ${marks:-нет}"
    case "$marks" in
        *1073741824*) ok 'conntrack: бит 0x40000000 (zapret2 desync) выставлен' ;;
        *) fail 'в conntrack нет бита 0x40000000' ;;
    esac
    # Биты не должны пересекаться ни с SO_MARK MASQUE, ни с bypass hiawan.
    for bit in 0x00008000 0x10000000; do
        overlap=$((0x40000000 & bit))
        [ "$overlap" -eq 0 ] ||
            { fail "zapret2-бит пересекается с $bit"; return 1; }
    done
    ok 'биты 0x40000000 / 0x00008000 / 0x10000000 не пересекаются'
}

masque_phase() {
    "$CTL" warp register --profile "$WORK/warp.json" --apply >/dev/null ||
        { say 'FAIL: warp register'; return 1; }
    "$CTL" warp masque register --profile "$WORK/warp.json" \
        --config "$WORK/warp-masque.json" --apply >/dev/null ||
        { say 'FAIL: MASQUE enroll'; return 1; }
    [ -s "$WORK/masque.json" ] || { say 'FAIL: нет masque.json'; return 1; }
    OUT=$("$MQ" probe --config "$WORK/masque.json" --timeout "$TIMEOUT" 2>&1) ||
        { say "FAIL: probe: $OUT"; return 1; }
    case "$OUT" in
        *'"probe_ok":true'*) ok "MASQUE probe: $OUT" ;;
        *) say "FAIL: probe: $OUT"; return 1 ;;
    esac

    STATUS=$("$CTL" warp masque status --config "$WORK/warp-masque.json" 2>/dev/null)
    FWMARK=$(printf '%s\n' "$STATUS" | sed -n 's/.*"fwmark"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -n 1)
    [ -n "$FWMARK" ] || { say 'FAIL: нет fwmark в status'; return 1; }
    say "MASQUE SO_MARK=$FWMARK (0x8000)"
    [ "$FWMARK" -eq 32768 ] && ok 'SO_MARK QUIC = 0x8000' ||
        { fail 'SO_MARK QUIC != 0x8000'; return 1; }

    IPV4=$(sed -n 's/.*"ipv4"[[:space:]]*:[[:space:]]*"\([^"/]*\).*/\1/p' \
        "$WORK/masque.json" | head -n 1)
    [ -n "$IPV4" ] || { say 'FAIL: нет ipv4 в masque.json'; return 1; }
    "$MQ" run --config "$WORK/masque.json" >"$WORK/run.log" 2>&1 &
    PID=$!
    i=0
    while [ "$i" -lt 40 ]; do
        ip link show dev "$DEV" >/dev/null 2>&1 && break
        i=$((i + 1))
        sleep 1
    done
    ip link show dev "$DEV" >/dev/null 2>&1 || {
        tail -n 3 "$WORK/run.log" >&2
        say 'FAIL: TUN не появился'
        return 1
    }
    ip address add "$IPV4/32" dev "$DEV"
    ip link set mtu 1280 dev "$DEV" up
    # Host-route вместо ip rule: fw4/nft/PBR не трогаем, всё снимается в trap.
    ip route add 1.1.1.1/32 dev "$DEV" src "$IPV4"
    ip route add 1.0.0.1/32 dev "$DEV" src "$IPV4"
    ROUTE_ADDED=1

    TRACE=$(wget -qO- --timeout=12 --no-check-certificate \
        --header 'Host: one.one.one.one' \
        https://one.one.one.one/cdn-cgi/trace 2>&1) ||
        { say "FAIL: wget trace: $TRACE"; return 1; }
    printf '%s\n' "$TRACE" | grep -E '^(ip|warp|loc)='
    case "$TRACE" in
        *'warp=on'*) ok 'данные идут через MASQUE-TUN (warp=on)' ;;
        *) say 'FAIL: в trace нет warp=on'; return 1 ;;
    esac
}

run_e2e() {
    [ "$(id -u)" = 0 ] || { say 'FAIL: нужен root'; exit 1; }
    mkdir -p "$WORK" && chmod 700 "$WORK"
    save_state
    trap on_exit 0
    trap 'exit 130' INT
    trap 'exit 143' TERM
    preflight || exit 1
    install_zapret2
    zapret_phase || exit 1
    masque_phase || exit 1
    stale_report || true
    if [ "$FAILED" -eq 0 ]; then
        ok 'MASQUE+ZAPRET2 E2E: PASS'
    else
        say 'MASQUE+ZAPRET2 E2E: FAIL'
    fi
    exit "$FAILED"
}

usage() { sed -n '2,34p' "$0" | sed 's/^# \{0,1\}//'; }

case "${1:-}" in
    preflight) preflight ;;
    stale) stale_report || exit 1 ;;
    cleanup)
        restore_state || exit 1
        rm -f "$STATE"
        ok 'состояние MASQUE+zapret2 снято'
        ;;
    run) run_e2e ;;
    *) usage; exit 2 ;;
esac
