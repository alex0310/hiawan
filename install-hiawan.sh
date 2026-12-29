#!/bin/sh
#
# hiawan — установщик минимальной конфигурации для OpenWrt
#
# Использование:
#   sh install-hiawan.sh [версия] [опции]
#   sh install-hiawan.sh --archive /tmp/hiawan-0.9.0-25.12.5-mipsel_24kc-apk.zip
#
# Запуск с роутера:
#   wget -qO- https://raw.githubusercontent.com/alex0310/hiawan/main/install-hiawan.sh | sh
#   wget -qO- .../install-hiawan.sh | sh -s -- --yes
#
# Переменные окружения:
#   HIAWAN_VERSION=0.9.0
#   HIAWAN_YES=1
#   HIAWAN_PKG_LOG=/tmp/hiawan-pkg.log
#
REPO="alex0310/hiawan"
PKG_LOG="${HIAWAN_PKG_LOG:-/tmp/hiawan-pkg.log}"
APK_KEY_NAME="zapret2-apk-key.pem"
APK_KEY_PATH="/etc/apk/keys/$APK_KEY_NAME"

VERSION="${HIAWAN_VERSION:-}"
ARCHIVE="${HIAWAN_ARCHIVE:-}"
WITH_LUCI=""
FORCE=0
NO_UPDATE=0
ALLOW_UNSUPPORTED=0
DRY_RUN=0
ASSUME_YES=0
START_FAILED=0

case "${HIAWAN_YES:-0}" in
    1|yes|YES|true|TRUE) ASSUME_YES=1 ;;
    *) ASSUME_YES=0 ;;
esac

PKG_MGR=""
PKG_FMT=""
OWRT=""
OWRT_USE=""
ARCH=""
DISTRIB_ARCH=""
ASSET=""
ASSET_URL=""
WORKDIR=""
EXTRACT_DIR=""
ZIP_PATH=""
DL=""
UNZIP=""
PKG_INDEX_READY=0
APK_KEY_READY=0
INSTALL_LUCI=0
CONFLICT_SVCS=""
CONFLICT_REPORT=""
P_STEERD=""
P_CTL=""
P_DNSD=""
P_KMOD=""
P_LUCI=""

log() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "ПРЕДУПРЕЖДЕНИЕ: $*" >&2; }
die() { printf '%s\n' "ОШИБКА: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
    cat <<'EOF'
hiawan — установщик минимальной конфигурации для OpenWrt

Использование:
  sh install-hiawan.sh [версия] [опции]

Аргументы:
  версия                 Версия релиза, например 0.9.0 или v0.9.0.
                         По умолчанию — последний релиз GitHub.

Опции:
  --no-luci              Не устанавливать luci-app-hiawan.
  --with-luci            Установить LuCI, даже если luci-base не найден.
  --yes, -y              Не задавать вопросов.
  --force                Переустановить пакеты.
  --no-update            Не выполнять apk update / opkg update.
  --allow-unsupported    Разрешить близкую версию OpenWrt с предупреждением.
  --dry-run              Показать план установки, ничего не меняя.
  --archive ФАЙЛ         Использовать локальный release-архив .zip.
  -h, --help             Показать справку.

Переменные окружения:
  HIAWAN_VERSION, HIAWAN_YES=1, HIAWAN_ARCHIVE, HIAWAN_PKG_LOG
EOF
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help) usage; exit 0 ;;
            --no-luci) WITH_LUCI=0 ;;
            --with-luci) WITH_LUCI=1 ;;
            --yes|-y) ASSUME_YES=1 ;;
            --force) FORCE=1 ;;
            --no-update) NO_UPDATE=1 ;;
            --allow-unsupported) ALLOW_UNSUPPORTED=1 ;;
            --dry-run) DRY_RUN=1 ;;
            --archive)
                shift
                [ $# -gt 0 ] || die "нужен путь к архиву после --archive"
                ARCHIVE="$1"
                ;;
            --)
                shift
                break
                ;;
            -*)
                die "Неизвестная опция: $1"
                ;;
            *)
                if [ -n "$VERSION" ]; then
                    die "Версия указана дважды: $VERSION и $1"
                fi
                VERSION="$1"
                ;;
        esac
        shift
    done
    if [ $# -gt 0 ]; then
        [ -z "$VERSION" ] || die "Лишние аргументы: $*"
        VERSION="$1"
        shift
    fi
    [ $# -eq 0 ] || die "Лишние аргументы: $*"
    VERSION="${VERSION#v}"
    if [ -n "$VERSION" ]; then
        validate_version "$VERSION" || die "Некорректная версия: $VERSION"
    fi
}

validate_version() {
    case "$1" in
        ''|*[!0-9A-Za-z._-]*|[0-9]*) [ -n "$1" ] || return 1 ;;
    esac
    case "$1" in
        [0-9]*)
            case "$1" in
                *..*|*.) return 1 ;;
            esac
            return 0
            ;;
        *) return 1 ;;
    esac
}

ask_yes_no() {
    prompt="$1"; default="$2"; answer=""
    if [ "$ASSUME_YES" = 1 ]; then
        [ "$default" = yes ]
        return $?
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

require_openwrt() {
    [ -f /etc/openwrt_release ] || die "Это не OpenWrt: не найден /etc/openwrt_release"
    . /etc/openwrt_release
    OWRT="${DISTRIB_RELEASE:-}"
    DISTRIB_ARCH="${DISTRIB_ARCH:-}"
    [ -n "$OWRT" ] || die "Не удалось определить версию OpenWrt"
}

detect_pkg_mgr() {
    if have apk && [ -f /etc/apk/arch ]; then
        PKG_MGR=apk; PKG_FMT=apk
    elif have opkg; then
        PKG_MGR=opkg; PKG_FMT=ipk
    else
        die "Не найден apk или opkg"
    fi
}

detect_arch() {
    ARCH=""
    if [ "$PKG_MGR" = apk ] && [ -r /etc/apk/arch ]; then
        ARCH=$(tr -d '\r\n' < /etc/apk/arch 2>/dev/null)
    fi
    [ -n "$ARCH" ] || ARCH="$DISTRIB_ARCH"
    if [ -z "$ARCH" ] && [ "$PKG_MGR" = apk ]; then
        ARCH=$(apk --print-arch 2>/dev/null)
    fi
    [ -n "$ARCH" ] || die "Не удалось определить архитектуру пакетов"
}

resolve_owrt() {
    OWRT_USE="$OWRT"
    case "$OWRT" in
        24.10.5|24.10.6|24.10.7|24.10.8|25.12.5|25.12.6|25.12.7) return 0 ;;
        24.10|24.10.*) OWRT_USE=24.10.5 ;;
        25.12|25.12.*) OWRT_USE=25.12.6 ;;
        *) die "Нет пакетов для OpenWrt $OWRT" ;;
    esac
    warn "Версия OpenWrt $OWRT не совпадает с поддерживаемой $OWRT_USE."
    if [ "$ALLOW_UNSUPPORTED" = 1 ] || [ "$DRY_RUN" = 1 ]; then
        return 0
    fi
    if ! ask_yes_no "Продолжить для $OWRT_USE? [y/N]" no; then
        die "Для продолжения укажите --allow-unsupported"
    fi
}

detect_downloader() {
    if have curl; then DL=curl
    elif have wget; then DL=wget
    elif have uclient-fetch; then DL=uclient-fetch
    else DL=""
    fi
}

fetch_url() {
    case "$DL" in
        curl) curl -fsSL --connect-timeout 15 --max-time 30 "$1" ;;
        wget) wget -q -T 30 -O - "$1" ;;
        uclient-fetch) uclient-fetch -q -T 30 -O - "$1" ;;
        *) return 1 ;;
    esac
}

download_file() {
    case "$DL" in
        curl) curl -fsSL --connect-timeout 15 --max-time 180 -o "$2" "$1" ;;
        wget) wget -q -T 30 -O "$2" "$1" ;;
        uclient-fetch) uclient-fetch -q -T 180 -O "$2" "$1" ;;
        *) return 1 ;;
    esac
}

download_api_file() {
    # API-эндпоинт /releases/assets/<id> отдаёт бинарник только с Accept:
    # application/octet-stream и редиректит на release-assets.githubusercontent.com.
    # Это обход сетей, где github.com:443 недоступен, а api.github.com работает.
    if have curl; then
        curl -fsSL --connect-timeout 15 --max-time 300 \
            -H "Accept: application/octet-stream" -o "$2" "$1"
    elif have uclient-fetch; then
        uclient-fetch -q -T 180 --header="Accept: application/octet-stream" \
            -O "$2" "$1"
    elif have wget; then
        wget -q -T 60 --header="Accept: application/octet-stream" \
            -O "$2" "$1"
    else
        return 1
    fi
}

github_api_asset_download() {
    out=$1
    [ -n "$VERSION" ] || return 1
    json=$(fetch_url "https://api.github.com/repos/$REPO/releases/tags/v$VERSION" 2>/dev/null) || json=""
    [ -n "$json" ] || return 1
    asset_id=$(printf '%s' "$json" |
        sed 's#"url":"https://api.github.com/repos/[^"]*/releases/assets/#\n#g' |
        grep -F "\"name\":\"$ASSET\"" |
        sed -n 's/^\([0-9][0-9]*\).*/\1/p' | head -n 1)
    [ -n "$asset_id" ] || return 1
    log "Прямая загрузка не удалась; скачивание через GitHub API (asset $asset_id)..."
    download_api_file \
        "https://api.github.com/repos/$REPO/releases/assets/$asset_id" "$out"
}

latest_version() {
    json=$(fetch_url "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null) || json=""
    if [ -n "$json" ]; then
        tag=$(printf '%s\n' "$json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
        tag="${tag#v}"
        if validate_version "$tag"; then printf '%s\n' "$tag"; return 0; fi
    fi
    return 1
}

resolve_version() {
    if [ -n "$ARCHIVE" ]; then
        [ -n "$VERSION" ] || VERSION="local"
        return 0
    fi
    if [ -n "$VERSION" ]; then
        validate_version "$VERSION" || die "Некорректная версия: $VERSION"
        return 0
    fi
    ensure_downloader
    log "Определение последней версии..."
    VERSION=$(latest_version) || die "Не удалось определить версию. Укажите её явно."
    log "Последняя версия: $VERSION"
}

ensure_downloader() {
    detect_downloader
    [ -n "$DL" ] && return 0
    log "Не найден curl, wget или uclient-fetch. Устанавливаю curl..."
    ensure_pkg_index || true
    pkg_add_feed curl || die "Не удалось установить curl"
    detect_downloader
    [ -n "$DL" ] || die "Для скачивания нужен curl, wget или uclient-fetch"
}

detect_unzip() {
    if have unzip; then UNZIP=unzip; return 0; fi
    if have busybox && busybox --list 2>/dev/null | grep -qx unzip; then UNZIP=busybox; return 0; fi
    if have python3; then UNZIP=python3; return 0; fi
    return 1
}

ensure_unzip() {
    detect_unzip && return 0
    log "Не найден unzip. Устанавливаю unzip..."
    ensure_pkg_index || true
    pkg_add_feed unzip || die "Не удалось установить unzip"
    detect_unzip && return 0
    die "Для распаковки архива нужен unzip"
}

check_space() {
    root_avail=$(df -k / 2>/dev/null | awk 'NR == 2 { print $4 }')
    tmp_avail=$(df -k /tmp 2>/dev/null | awk 'NR == 2 { print $4 }')
    mem_avail=$(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo 2>/dev/null)
    [ -n "$mem_avail" ] || mem_avail=$(awk '/^MemFree:/ { print $2 }' /proc/meminfo 2>/dev/null)
    case "$root_avail" in ''|*[!0-9]*) ;; *) [ "$root_avail" -lt 10240 ] && warn "Мало свободного места на /: ${root_avail} КБ" ;; esac
    case "$tmp_avail" in ''|*[!0-9]*) ;; *) [ "$tmp_avail" -lt 5120 ] && warn "Мало свободного места в /tmp: ${tmp_avail} КБ" ;; esac
    case "$mem_avail" in ''|*[!0-9]*) ;; *) [ "$mem_avail" -lt 16384 ] && warn "Мало свободной памяти: ${mem_avail} КБ" ;; esac
}

make_workdir() {
    WORKDIR=$(mktemp -d /tmp/hiawan-install.XXXXXX 2>/dev/null || true)
    if [ -z "$WORKDIR" ]; then
        WORKDIR="/tmp/hiawan-install.$$"
        mkdir -p "$WORKDIR" || die "Не удалось создать временный каталог"
    fi
    trap cleanup 0 1 2 15
    EXTRACT_DIR="$WORKDIR/extract"
    ZIP_PATH="$WORKDIR/${ASSET:-hiawan.zip}"
    mkdir -p "$EXTRACT_DIR"
}

cleanup() {
    [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ] && rm -rf "$WORKDIR"
}

download_asset() {
    if [ -n "$ARCHIVE" ]; then
        [ -f "$ARCHIVE" ] || die "Архив не найден: $ARCHIVE"
        cp "$ARCHIVE" "$ZIP_PATH" || die "Не удалось скопировать архив"
        return 0
    fi
    detect_downloader
    [ -n "$DL" ] || die "Нет curl/wget/uclient-fetch для скачивания"
    log "Скачивание: $ASSET_URL"
    if download_file "$ASSET_URL" "$ZIP_PATH" && [ -s "$ZIP_PATH" ]; then
        return 0
    fi
    rm -f "$ZIP_PATH"
    warn "Не удалось скачать напрямую; пробую через GitHub API..."
    if github_api_asset_download "$ZIP_PATH" && [ -s "$ZIP_PATH" ]; then
        return 0
    fi
    die "Не удалось скачать архив: $ASSET_URL"
}

zip_cat() {
    case "$UNZIP" in
        unzip) unzip -p "$ZIP_PATH" "$1" ;;
        busybox) busybox unzip -p "$ZIP_PATH" "$1" ;;
        python3)
            python3 - "$ZIP_PATH" "$1" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    sys.stdout.buffer.write(z.read(sys.argv[2]))
PY
            ;;
        *) return 1 ;;
    esac
}

zip_list() {
    case "$UNZIP" in
        unzip) unzip -Z1 "$ZIP_PATH" ;;
        busybox) busybox unzip -l "$ZIP_PATH" | awk 'NR > 3 && $4 != "" { print $4 }' ;;
        python3)
            python3 - "$ZIP_PATH" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for n in z.namelist():
        print(n)
PY
            ;;
        *) return 1 ;;
    esac
}

zip_find() {
    prefix=$1; suffix=$2
    grep -F "$prefix" "$WORKDIR/zip.list" | grep -F "$suffix" | head -n 1
}

verify_entry_sha() {
    base=$1
    expected=$(awk -v b="$base" '$2 == b { print $1; exit }' "$WORKDIR/SHA256SUMS")
    [ -n "$expected" ] || die "В SHA256SUMS нет $base"
    actual=$(zip_cat "$base" | sha256sum | awk '{ print $1 }')
    [ "$actual" = "$expected" ] || die "SHA256SUMS не совпал: $base"
}

prepare_archive() {
    ensure_unzip
    log "Проверка и подготовка архива..."
    zip_list > "$WORKDIR/zip.list" || die "Не удалось прочитать список файлов архива"
    if ! grep -qx 'SHA256SUMS' "$WORKDIR/zip.list"; then
        die "В архиве нет SHA256SUMS"
    fi
    zip_cat SHA256SUMS > "$WORKDIR/SHA256SUMS" || die "Не удалось извлечь SHA256SUMS"
    [ -s "$WORKDIR/SHA256SUMS" ] || die "Пустой SHA256SUMS"

    if [ "$PKG_FMT" = apk ]; then
        E_STEERD=$(zip_find "hiawan-steerd-" ".apk") || true
        E_CTL=$(zip_find "hiawan-ctl-" ".apk") || true
        E_DNSD=$(zip_find "hiawan-plugin-dnsd-" ".apk") || true
        E_LUCI=$(zip_find "luci-app-hiawan-" ".apk") || true
    else
        E_STEERD=$(zip_find "hiawan-steerd_" "_${ARCH}.ipk") || true
        E_CTL=$(zip_find "hiawan-ctl_" "_${ARCH}.ipk") || true
        E_DNSD=$(zip_find "hiawan-plugin-dnsd_" "_${ARCH}.ipk") || true
        E_LUCI=$(zip_find "luci-app-hiawan_" ".ipk") || true
    fi
    [ -n "$E_STEERD" ] || die "В архиве нет hiawan-steerd"
    [ -n "$E_CTL" ] || die "В архиве нет hiawan-ctl"
    [ -n "$E_DNSD" ] || die "В архиве нет hiawan-plugin-dnsd"
    if [ "$INSTALL_LUCI" = 1 ] && [ -z "$E_LUCI" ]; then
        die "В архиве нет luci-app-hiawan"
    fi
    KVER=$(uname -r)
    if [ "$PKG_FMT" = apk ]; then
        E_KMOD=$(zip_find "kmod-hiawan-$KVER-" ".apk") || true
    else
        E_KMOD=$(zip_find "kmod-hiawan_$KVER-" ".ipk") || true
        [ -n "$E_KMOD" ] || E_KMOD=$(zip_find "kmod-hiawan_${KVER}_" ".ipk") || true
    fi
    if [ -z "$E_KMOD" ]; then
        avail=$(grep -E '^kmod-hiawan' "$WORKDIR/zip.list" | tr '\n' ' ')
        die "В релизе нет kmod-hiawan для ядра $KVER. Установка отменена. Доступно: ${avail:-нет}"
    fi
    log "kmod-hiawan для ядра $KVER: $E_KMOD"

    mkdir -p "$WORKDIR/pkgs" "$WORKDIR/keys"
    for entry in "$E_KMOD" "$E_DNSD" "$E_CTL" "$E_STEERD"; do
        verify_entry_sha "$entry"
    done
    if [ "$INSTALL_LUCI" = 1 ]; then verify_entry_sha "$E_LUCI"; fi
    if grep -qx "$APK_KEY_NAME" "$WORKDIR/zip.list"; then
        verify_entry_sha "$APK_KEY_NAME"
        zip_cat "$APK_KEY_NAME" > "$WORKDIR/keys/$APK_KEY_NAME" || die "Не удалось извлечь ключ"
    elif [ -s "$APK_KEY_PATH" ]; then
        cp "$APK_KEY_PATH" "$WORKDIR/keys/$APK_KEY_NAME"
    fi

    for entry in "$E_KMOD" "$E_DNSD" "$E_CTL" "$E_STEERD" ${E_LUCI:+"$E_LUCI"}; do
        zip_cat "$entry" > "$WORKDIR/pkgs/$entry" || die "Не удалось извлечь $entry"
        [ -s "$WORKDIR/pkgs/$entry" ] || die "Пустой пакет $entry"
    done
    P_KMOD="$WORKDIR/pkgs/$E_KMOD"
    P_DNSD="$WORKDIR/pkgs/$E_DNSD"
    P_CTL="$WORKDIR/pkgs/$E_CTL"
    P_STEERD="$WORKDIR/pkgs/$E_STEERD"
    P_LUCI=""
    [ -n "$E_LUCI" ] && P_LUCI="$WORKDIR/pkgs/$E_LUCI"
    rm -f "$ZIP_PATH" "$WORKDIR/zip.list"
    sync 2>/dev/null || true
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
    log "SHA256SUMS: OK"
}

determine_luci() {
    if [ "$WITH_LUCI" = 1 ]; then INSTALL_LUCI=1
    elif [ "$WITH_LUCI" = 0 ]; then INSTALL_LUCI=0
    elif pkg_installed luci-base; then INSTALL_LUCI=1
    else INSTALL_LUCI=0
    fi
}

pkg_installed() {
    if [ "$PKG_MGR" = opkg ]; then
        opkg list-installed 2>/dev/null | awk -v p="$1" '$1 == p { f=1 } END { exit !f }'
    else
        apk info -e "$1" >/dev/null 2>&1
    fi
}

pkg_version() {
    if [ "$PKG_MGR" = opkg ]; then
        opkg list-installed 2>/dev/null | awk -v p="$1" '$1 == p { print $3; exit }'
    else
        apk list --installed "$1" 2>/dev/null | sed -n "s/^$1-\([^ ]*\).*/\1/p" | head -n 1
    fi
}

pkg_update() {
    if [ "$PKG_MGR" = opkg ]; then
        opkg update >>"$PKG_LOG" 2>&1
    else
        apk update >>"$PKG_LOG" 2>&1
    fi
}

ensure_pkg_index() {
    [ "$NO_UPDATE" = 1 ] && return 0
    [ "$PKG_INDEX_READY" = 1 ] && return 0
    log "Обновление списка пакетов..."
    if pkg_update; then PKG_INDEX_READY=1; return 0; fi
    warn "Не удалось обновить список пакетов. Продолжаю."
    PKG_INDEX_READY=1
    return 1
}

pkg_add_feed() {
    if [ "$PKG_MGR" = opkg ]; then
        opkg install "$@" >>"$PKG_LOG" 2>&1
    else
        apk add --no-cache "$@" >>"$PKG_LOG" 2>&1
    fi
}

pkg_add_local() {
    mode="$1"; shift
    if [ "$PKG_MGR" = opkg ]; then
        if [ "$mode" = reinstall ]; then
            opkg install --force-reinstall "$@" >>"$PKG_LOG" 2>&1
        else
            opkg install "$@" >>"$PKG_LOG" 2>&1
        fi
    else
        untrusted=""
        [ "$APK_KEY_READY" = 1 ] || untrusted="--allow-untrusted"
        if [ "$mode" = reinstall ]; then
            apk add --no-cache $untrusted --force-non-repository --force-reinstall "$@" >>"$PKG_LOG" 2>&1
        else
            apk add --no-cache $untrusted --force-non-repository "$@" >>"$PKG_LOG" 2>&1
        fi
    fi
}

pkg_add_local_overwrite() {
    if [ "$PKG_MGR" = opkg ]; then
        opkg install --force-reinstall --force-overwrite "$@" >>"$PKG_LOG" 2>&1
    else
        untrusted=""
        [ "$APK_KEY_READY" = 1 ] || untrusted="--allow-untrusted"
        apk add --no-cache $untrusted --force-non-repository --force-reinstall --force-overwrite "$@" >>"$PKG_LOG" 2>&1
    fi
}

install_apk_key() {
    [ "$PKG_MGR" = apk ] || return 0
    key_src="$WORKDIR/keys/$APK_KEY_NAME"
    if [ ! -s "$key_src" ] && [ -s "$APK_KEY_PATH" ]; then
        cp "$APK_KEY_PATH" "$key_src" || true
    fi
    if [ ! -s "$key_src" ]; then
        warn "В архиве нет $APK_KEY_NAME; будет использован --allow-untrusted"
        return 1
    fi
    grep -q 'BEGIN PUBLIC KEY' "$key_src" 2>/dev/null || {
        warn "Некорректный ключ $APK_KEY_NAME"
        return 1
    }
    APK_KEY_READY=1
    [ "$DRY_RUN" = 1 ] && return 0
    mkdir -p /etc/apk/keys
    if [ ! -f "$APK_KEY_PATH" ] || ! cmp -s "$key_src" "$APK_KEY_PATH"; then
        cp "$key_src" "$APK_KEY_PATH" || { warn "Не удалось скопировать ключ"; APK_KEY_READY=0; return 1; }
        chmod 644 "$APK_KEY_PATH" 2>/dev/null || true
        log "Ключ APK установлен: $APK_KEY_PATH"
    fi
    return 0
}

verify_apks() {
    [ "$PKG_MGR" = apk ] || return 0
    [ "$APK_KEY_READY" = 1 ] || return 0
    for f in "$P_KMOD" "$P_DNSD" "$P_CTL" "$P_STEERD" ${P_LUCI:+$P_LUCI}; do
        [ -n "$f" ] || continue
        if ! apk verify --keys-dir "$WORKDIR/keys" "$f" >>"$PKG_LOG" 2>&1; then
            die "Подпись APK не прошла проверку: $(basename "$f")"
        fi
    done
    log "Подписи APK: OK"
}

service_running() {
    [ -x "/etc/init.d/$1" ] && "/etc/init.d/$1" running >/dev/null 2>&1
}

service_enabled() {
    [ -x "/etc/init.d/$1" ] && "/etc/init.d/$1" enabled >/dev/null 2>&1
}

note_conflict() {
    svc="$1"; desc="$2"
    case " $CONFLICT_SVCS " in
        *" $svc "*) return 0 ;;
    esac
    CONFLICT_SVCS="$CONFLICT_SVCS $svc"
    CONFLICT_REPORT="${CONFLICT_REPORT}  - $desc
"
}

detect_dns_conflicts() {
    CONFLICT_SVCS=""
    CONFLICT_REPORT=""
    for svc in https-dns-proxy nextdns smartdns stubby dnscrypt-proxy dnscrypt-proxy2 AdGuardHome adguardhome mosdns unbound dnsproxy; do
        if service_running "$svc" || service_enabled "$svc"; then
            note_conflict "$svc" "$svc (запущен/включён)"
        elif pkg_installed "$svc" && [ -x "/etc/init.d/$svc" ]; then
            note_conflict "$svc" "$svc (установлен)"
        fi
    done
    for init in /etc/init.d/*; do
        [ -x "$init" ] || continue
        svc=${init##*/}
        case "$svc" in
            dnsmasq|odhcpd|hiawan|hiawan-*) continue ;;
        esac
        low=$(printf '%s' "$svc" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')
        case "$low" in
            *dns*|*nextdns*|*smartdns*|*stubby*|*dnscrypt*|*adguard*|*unbound*|*mosdns*|*dnsproxy*)
                if service_running "$svc" || service_enabled "$svc"; then
                    note_conflict "$svc" "$svc (запущен/включён)"
                fi
                ;;
        esac
    done
    if [ -n "$CONFLICT_REPORT" ]; then
        warn "Обнаружены DNS-сервисы, конфликтующие с Hiawan DNS:"
        printf '%s' "$CONFLICT_REPORT" >&2
    fi
}

port_busy() {
    have netstat || return 1
    netstat -lnup 2>/dev/null | grep -Eq "[:.]$1[[:space:]]"
}

dns_port_busy_foreign() {
    have netstat || return 1
    netstat -lnup 2>/dev/null | awk '$4 ~ /[.:]53$/ && $NF !~ /dnsmasq/ { f=1 } END { exit !f }'
}

disable_dns_conflicts() {
    if [ -z "${CONFLICT_SVCS# }" ]; then
        log "DNS-конфликтов не обнаружено."
        return 0
    fi
    if [ "$DRY_RUN" = 1 ]; then
        log "DNS-конфликты: будут остановлены и отключены:$CONFLICT_SVCS"
        return 0
    fi
    if ! ask_yes_no "Остановить и отключить найденные DNS-сервисы? [Y/n]" yes; then
        die "Установка отменена: устраните DNS-конфликты вручную"
    fi
    any=0
    for svc in $CONFLICT_SVCS; do
        [ -x "/etc/init.d/$svc" ] || continue
        "/etc/init.d/$svc" stop >/dev/null 2>&1 || true
        "/etc/init.d/$svc" disable >/dev/null 2>&1 || true
        log "DNS-конфликт остановлен и отключён: $svc"
        any=1
    done
    if [ "$any" = 1 ]; then
        /etc/init.d/firewall reload >/dev/null 2>&1 || true
        sleep 1
    fi
    if port_busy 5353; then
        attempt=0
        while [ "$attempt" -lt 5 ] && port_busy 5353; do
            sleep 1
            attempt=$((attempt + 1))
        done
        if port_busy 5353; then
            die "Порт 5353 (Hiawan dnsd) всё ещё занят другим процессом"
        fi
    fi
    if dns_port_busy_foreign; then
        die "Порт 53 занят процессом, не являющимся dnsmasq"
    fi
}

check_dns_ports() {
    if port_busy 5353 && ! service_running hiawan; then
        warn "Порт 5353 занят другим процессом"
    fi
    if dns_port_busy_foreign; then
        warn "Порт 53 занят процессом, не являющимся dnsmasq"
    fi
}

check_flow_offload() {
    [ -f /etc/config/firewall ] || return 0
    have uci || return 0
    fo=$(uci -q get firewall.@defaults[0].flow_offloading 2>/dev/null || true)
    foh=$(uci -q get firewall.@defaults[0].flow_offloading_hw 2>/dev/null || true)
    if [ "$fo" = "1" ] || [ "$foh" = "1" ]; then
        warn "Обнаружен firewall flow_offloading ($fo/$foh); Hiawan требует его отключения."
        if [ "$DRY_RUN" = 1 ]; then
            log "Будет отключён flow_offloading/flow_offloading_hw"
            return 0
        fi
        uci -q set firewall.@defaults[0].flow_offloading='0' || true
        uci -q set firewall.@defaults[0].flow_offloading_hw='0' || true
        uci commit firewall >/dev/null 2>&1 || true
        /etc/init.d/firewall reload >/dev/null 2>&1 || true
        log "flow_offloading отключён"
    fi
}

install_deps() {
    ensure_pkg_index || true
    deps="ca-bundle ip-full nftables kmod-nft-queue kmod-nft-netdev curl"
    if [ "$INSTALL_LUCI" = 1 ]; then deps="$deps rpcd-mod-ucode"; fi
    for dep in $deps; do
        if pkg_installed "$dep"; then continue; fi
        log "Установка зависимости $dep..."
        if ! pkg_add_feed "$dep"; then
            tail -n 30 "$PKG_LOG" >&2 2>/dev/null || true
            die "Не удалось установить зависимость $dep"
        fi
        sync 2>/dev/null || true
        echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
    done
}

install_local_batch() {
    [ $# -gt 0 ] || return 0
    mode=normal
    [ "$FORCE" = 1 ] && mode=reinstall
    if pkg_add_local "$mode" "$@"; then return 0; fi
    warn "Повтор установки с --force-reinstall --force-overwrite..."
    if pkg_add_local_overwrite "$@"; then return 0; fi
    tail -n 40 "$PKG_LOG" >&2 2>/dev/null || true
    die "Не удалось установить пакеты: $*"
}

install_main_packages() {
    ensure_pkg_index || true
    log "Установка минимального набора пакетов Hiawan..."
    install_local_batch "$P_KMOD"
    rm -f "$P_KMOD"
    modprobe hiawan >/dev/null 2>&1 || true
    if ! grep -q '^hiawan ' /proc/modules 2>/dev/null; then
        die "kmod-hiawan установлен, но модуль hiawan не загрузился"
    fi
    install_local_batch "$P_DNSD" "$P_CTL"
    rm -f "$P_DNSD" "$P_CTL"
    if [ "$INSTALL_LUCI" = 1 ]; then
        install_local_batch "$P_STEERD" "$P_LUCI"
        rm -f "$P_STEERD" "$P_LUCI"
    else
        install_local_batch "$P_STEERD"
        rm -f "$P_STEERD"
    fi
    if [ "$INSTALL_LUCI" = 1 ]; then
        rm -rf /tmp/luci-modulecache /tmp/luci-modulecache.* /tmp/luci-indexcache* 2>/dev/null || true
        if [ -x /etc/init.d/rpcd ]; then
            /etc/init.d/rpcd restart >/dev/null 2>&1 || true
        fi
    fi
    sync 2>/dev/null || true
    echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
    log "Пакеты установлены."
}

start_hiawan() {
    [ -x /etc/init.d/hiawan ] || { warn "Не найден /etc/init.d/hiawan"; return 1; }
    log "Включение и запуск hiawan..."
    /etc/init.d/hiawan enable >/dev/null 2>&1 || true
    /etc/init.d/hiawan restart >/dev/null 2>&1 || true
    attempt=0
    while [ "$attempt" -lt 15 ]; do
        pid=$(pidof hiawan-steerd 2>/dev/null | awk '{ print $1 }')
        if [ -n "$pid" ] && [ -d "/proc/$pid" ] && [ -S /run/hiawan/ctl.sock ]; then
            log "Статус hiawan: запущен (pid $pid)"
            return 0
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    warn "Сервис hiawan не запустился. Последние записи:"
    logread 2>/dev/null | grep -iE 'hiawan' | tail -n 20 >&2 || true
    return 1
}

verify_install() {
    if pkg_installed hiawan-steerd; then
        log "hiawan-steerd: $(pkg_version hiawan-steerd)"
    fi
    if [ "$PKG_MGR" = apk ] && [ "$APK_KEY_READY" = 1 ]; then
        log "Подпись APK: ключ $APK_KEY_NAME"
    fi
    if [ "$INSTALL_LUCI" = 1 ]; then
        [ -f /usr/share/luci/menu.d/luci-app-hiawan.json ] || warn "Не найден файл меню LuCI"
    fi
    if have nslookup; then
        dns_ok=0
        attempt=0
        while [ "$attempt" -lt 12 ]; do
            if nslookup example.com 127.0.0.1 >/dev/null 2>&1; then
                dns_ok=1
                break
            fi
            attempt=$((attempt + 1))
            sleep 1
        done
        if [ "$dns_ok" = 1 ]; then
            log "DNS через 127.0.0.1: OK"
        else
            warn "DNS-проверка через 127.0.0.1 не прошла"
        fi
    fi
}

print_plan() {
    log "OpenWrt: $OWRT (пакеты: $OWRT_USE)"
    log "Архитектура: $ARCH"
    log "Формат пакетов: $PKG_FMT"
    log "Версия: $VERSION"
    if [ -n "$ARCHIVE" ]; then log "Архив: $ARCHIVE"; else log "Архив: $ASSET"; fi
    if [ "$PKG_FMT" = apk ]; then log "Подпись APK: ключ $APK_KEY_NAME"; fi
    if [ "$INSTALL_LUCI" = 1 ]; then log "LuCI: установить luci-app-hiawan"; else log "LuCI: не устанавливать"; fi
    log "Минимальный набор: hiawan-steerd, hiawan-ctl, hiawan-plugin-dnsd, kmod-hiawan$( [ "$INSTALL_LUCI" = 1 ] && printf ', luci-app-hiawan' )"
    if [ -n "$CONFLICT_REPORT" ]; then
        log "DNS-конфликты:"
        printf '%s' "$CONFLICT_REPORT"
    else
        log "DNS-конфликты: не обнаружены"
    fi
    log "Сервис: будет включён и запущен сразу после установки"
}

print_summary() {
    log ""
    log "Установка завершена."
    log "  Версия: $VERSION"
    log "  OpenWrt: $OWRT / $ARCH / $PKG_FMT"
    if [ "$INSTALL_LUCI" = 1 ]; then
        log "  LuCI: http://<IP-роутера>/cgi-bin/luci/admin/services/hiawan/overview"
    fi
    if [ "$START_FAILED" = 1 ]; then
        log "  Сервис: НЕ запущен"
    else
        log "  Сервис: запущен"
    fi
}

main() {
    parse_args "$@"
    : >"$PKG_LOG" 2>/dev/null || PKG_LOG=/dev/null
    [ "$(id -u)" = 0 ] || die "Запустите скрипт от root"

    require_openwrt
    detect_pkg_mgr
    detect_arch
    resolve_owrt
    if [ -z "$ARCHIVE" ]; then
        detect_downloader
        [ -n "$DL" ] || [ "$DRY_RUN" = 1 ] || ensure_downloader
        ASSET="hiawan-$( [ -n "$VERSION" ] && printf '%s' "$VERSION" || printf 'latest' )-$OWRT_USE-$ARCH-$PKG_FMT.zip"
        ASSET_URL="https://github.com/$REPO/releases/download/v$VERSION/$ASSET"
    fi
    resolve_version
    if [ -z "$ARCHIVE" ]; then
        ASSET="hiawan-$VERSION-$OWRT_USE-$ARCH-$PKG_FMT.zip"
        ASSET_URL="https://github.com/$REPO/releases/download/v$VERSION/$ASSET"
    fi

    determine_luci
    make_workdir
    check_space
    detect_dns_conflicts
    check_dns_ports

    if [ "$DRY_RUN" = 1 ] && [ -z "$ARCHIVE" ]; then
        print_plan
        log "Режим --dry-run: изменения не выполнялись."
        exit 0
    fi

    log "Подготовка архива..."
    download_asset
    prepare_archive
    install_apk_key || true
    verify_apks
    print_plan

    if [ "$DRY_RUN" = 1 ]; then
        log "Режим --dry-run: изменения не выполнялись."
        exit 0
    fi

    if service_running hiawan; then
        log "Остановка существующего Hiawan перед обновлением..."
        /etc/init.d/hiawan stop >/dev/null 2>&1 || true
        sleep 1
    fi
    disable_dns_conflicts
    check_flow_offload
    install_deps
    install_main_packages
    if ! start_hiawan; then START_FAILED=1; fi
    verify_install
    print_summary
    [ "$START_FAILED" = 1 ] && exit 1
    exit 0
}

main "$@"
