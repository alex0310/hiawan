#!/bin/sh
#
# hiawan — удаление пакетов и runtime-состояния Hiawan.
#
# Использование:
#   sh uninstall-hiawan.sh [--purge] [--yes] [--dry-run]
#
# По умолчанию конфигурация и секреты в /etc/hiawan сохраняются.
# --purge удаляет также /etc/hiawan, /etc/config/hiawan и профили.
#
set -eu

PURGE=0
ASSUME_YES=0
DRY_RUN=0
REPO="alex0310/hiawan"

log() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "ПРЕДУПРЕЖДЕНИЕ: $*" >&2; }
die() { printf '%s\n' "ОШИБКА: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
    cat <<'EOF'
hiawan — удаление Hiawan

Использование:
  sh uninstall-hiawan.sh [--purge] [--yes] [--dry-run]

Опции:
  --purge       Удалить также /etc/hiawan (spec, secrets, списки, профили) и /etc/config/hiawan.
  --yes, -y     Не задавать вопросов.
  --dry-run     Показать план удаления, ничего не меняя.
  -h, --help    Показать справку.

Пакеты Hiawan удаляются через apk/opkg. Общие зависимости OpenWrt
(nftables, ip-full, ca-bundle и т.п.) и ключ zapret2-apk-key.pem
не удаляются, если используется Zapret2.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --purge) PURGE=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        --dry-run) DRY_RUN=1 ;;
        *) die "Неизвестная опция: $1" ;;
    esac
    shift
done

ask_yes_no() {
    prompt="$1"; default="$2"; answer=""
    if [ "$ASSUME_YES" = 1 ]; then
        return 0
    fi
    [ -r /dev/tty ] || return 1
    printf '%s ' "$prompt" >/dev/tty
    IFS= read -r answer < /dev/tty || answer=""
    [ -n "$answer" ] || answer="$default"
    case "$answer" in
        y|Y|yes|YES|Да|да|д|Д) return 0 ;;
        *) return 1 ;;
    esac
}

detect_pkg_mgr() {
    if have apk && [ -f /etc/apk/arch ]; then PKG_MGR=apk; PKG_FMT=apk
    elif have opkg; then PKG_MGR=opkg; PKG_FMT=ipk
    else PKG_MGR=""; PKG_FMT=""
    fi
}

pkg_installed() {
    if [ "$PKG_MGR" = opkg ]; then
        opkg list-installed 2>/dev/null | awk -v p="$1" '$1 == p { f=1 } END { exit !f }'
    elif [ "$PKG_MGR" = apk ]; then
        apk info -e "$1" >/dev/null 2>&1
    else
        return 1
    fi
}

list_hiawan_packages() {
    if [ "$PKG_MGR" = opkg ]; then
        opkg list-installed 2>/dev/null | awk '{print $1}' | \
            grep -E '^(hiawan-|luci-app-hiawan$|kmod-hiawan$)' || true
    elif [ "$PKG_MGR" = apk ]; then
        apk info 2>/dev/null | grep -E '^(hiawan-|luci-app-hiawan$|kmod-hiawan$)' || true
    fi
}

stop_services() {
    if [ "$DRY_RUN" = 1 ]; then
        [ -x /etc/init.d/hiawan-masque ] && log "Будет остановлен: hiawan-masque"
        [ -x /etc/init.d/hiawan ] && log "Будет остановлен: hiawan"
        return 0
    fi
    if [ -x /etc/init.d/hiawan-masque ]; then
        /etc/init.d/hiawan-masque stop >/dev/null 2>&1 || true
    fi
    if [ -x /etc/init.d/hiawan ]; then
        /etc/init.d/hiawan stop >/dev/null 2>&1 || true
    else
        pid=$(pidof hiawan-steerd 2>/dev/null | awk '{print $1}')
        [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    fi
    if [ -x /usr/sbin/hiawan-cleanup ]; then
        /usr/sbin/hiawan-cleanup all >/dev/null 2>&1 || true
    fi
}

cleanup_fallback() {
    # На случай если hiawan-cleanup уже недоступен.
    if have nft; then nft delete table inet hiawan >/dev/null 2>&1 || true; fi
    for dev in awg0 wg_warp hiawan-masque0 tun-fptn0; do
        ip link show dev "$dev" >/dev/null 2>&1 && ip link del dev "$dev" >/dev/null 2>&1 || true
    done
    table=101
    while [ "$table" -le 108 ]; do
        ip route flush table "$table" >/dev/null 2>&1 || true
        ip -6 route flush table "$table" >/dev/null 2>&1 || true
        table=$((table + 1))
    done
}

remove_packages() {
    pkgs=$(list_hiawan_packages | tr '\n' ' ')
    [ -n "${pkgs# }" ] || { log "Пакеты Hiawan не установлены."; return 0; }
    log "Пакеты к удалению: $pkgs"
    if [ "$DRY_RUN" = 1 ]; then return 0; fi
    if [ "$PKG_MGR" = apk ]; then
        apk del $pkgs >/dev/null 2>&1 || warn "apk del завершился с ошибкой"
    elif [ "$PKG_MGR" = opkg ]; then
        opkg remove $pkgs >/dev/null 2>&1 || warn "opkg remove завершился с ошибкой"
    fi
    # Добиваем оставшиеся пакеты Hiawan по одному: opkg при пакетном remove
    # может оставить зависимый пакет (например hiawan-ctl).
    for p in $(list_hiawan_packages); do
        if [ "$PKG_MGR" = apk ]; then
            apk del "$p" >/dev/null 2>&1 || true
        elif [ "$PKG_MGR" = opkg ]; then
            opkg remove "$p" >/dev/null 2>&1 || true
        fi
    done
    left=$(list_hiawan_packages | tr '\n' ' ')
    [ -z "${left# }" ] || warn "не удалось удалить пакеты: $left"
    if have rmmod; then
        rmmod hiawan >/dev/null 2>&1 || true
    fi
    rm -rf /tmp/luci-modulecache /tmp/luci-modulecache.* /tmp/luci-indexcache* 2>/dev/null || true
    [ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload >/dev/null 2>&1 || true
}

cleanup_config() {
    if [ "$PURGE" != 1 ]; then
        log "Конфигурация и секреты сохранены в /etc/hiawan (удалить: --purge)."
        if [ "$DRY_RUN" != 1 ]; then rm -rf /run/hiawan 2>/dev/null || true; fi
        return 0
    fi
    if [ "$DRY_RUN" = 1 ]; then
        log "Будет удалено: /etc/hiawan, /etc/config/hiawan*, /run/hiawan"
        return 0
    fi
    rm -rf /etc/hiawan /run/hiawan 2>/dev/null || true
    rm -f /etc/config/hiawan /etc/config/hiawan-* /etc/hiawan-* 2>/dev/null || true
    if [ "$PKG_MGR" = apk ] && ! pkg_installed zapret2 && ! pkg_installed zapret; then
        rm -f /etc/apk/keys/zapret2-apk-key.pem 2>/dev/null || true
    fi
}

main() {
    [ "$(id -u)" = 0 ] || die "Запустите скрипт от root"
    detect_pkg_mgr
    if [ "$PURGE" = 1 ]; then
        log "Hiawan: удаление с --purge ($PKG_MGR)"
    else
        log "Hiawan: удаление ($PKG_MGR)"
    fi
    if [ "$DRY_RUN" != 1 ] && ! ask_yes_no "Удалить Hiawan и связанные пакеты? [y/N]" no; then
        die "Удаление отменено"
    fi
    stop_services
    if [ "$DRY_RUN" != 1 ] && [ ! -x /usr/sbin/hiawan-cleanup ]; then
        cleanup_fallback
    fi
    remove_packages
    cleanup_config
    log "Готово."
}

main "$@"
