#!/bin/sh
# Гейт LuCI-пакета: JSON-валидность, запрет UCI/FPTN-панели, whitelist
# ctl-методов, синтаксис JS и неизменность модели «только JSON».
set -eu
cd "$(dirname "$0")/.."

ROOT=feeds/hiawan/luci-app-hiawan/files
UCODE="$ROOT/usr/share/rpcd/ucode/hiawan"
ACL="$ROOT/usr/share/rpcd/acl.d/luci-app-hiawan.json"
MENU="$ROOT/usr/share/luci/menu.d/luci-app-hiawan.json"
VIEW="$ROOT/www/luci-static/resources/view/hiawan/app4.js"
HOSTLIST="$ROOT/www/luci-static/resources/view/hiawan/hostlist47.js"
PLUGINS="$ROOT/www/luci-static/resources/view/hiawan/plugins47.js"
STATUS_DNS="$ROOT/www/luci-static/resources/view/status/include/70_hiawan_dns.js"

fail() { echo "FAIL: $1" >&2; exit 1; }

for f in "$UCODE" "$ACL" "$MENU" "$VIEW" "$HOSTLIST" "$PLUGINS" "$STATUS_DNS"; do
    [ -f "$f" ] || fail "нет $f"
done

python3 -m json.tool "$ACL" >/dev/null || fail "ACL: некорректный JSON"
python3 -m json.tool "$MENU" >/dev/null || fail "menu.d: некорректный JSON"
node --check "$VIEW" || fail "view: синтаксис JS"
node --check "$HOSTLIST" || fail "hostlist: синтаксис JS"
node --check "$PLUGINS" || fail "plugins: синтаксис JS"
node --check "$STATUS_DNS" || fail "status include: синтаксис JS"
grep -q "object: 'hiawan'" "$STATUS_DNS" || fail "status include: нет RPC hiawan"
grep -q "title: _('Hiawan DNS')" "$STATUS_DNS" || fail "status include: нет заголовка Hiawan DNS"
grep -q "'require view';" "$PLUGINS" || fail "plugins: нет require view"
grep -q 'Object.setPrototypeOf(PluginsView, view)' "$PLUGINS" || fail "plugins: нет связки прототипа"
grep -q 'function button(label, fn)' "$PLUGINS" || fail "plugins: нет хелпера button"
grep -q 'https://t.me/fptn_bot' "$PLUGINS" || fail "plugins: нет ссылки на токен-бот"
grep -q "'require view';" "$HOSTLIST" || fail "hostlist: нет require view"
grep -q 'Object.setPrototypeOf(HostListView, view)' "$HOSTLIST" || fail "hostlist: нет связки прототипа"
grep -q 'function button(label, fn)' "$HOSTLIST" || fail "hostlist: нет хелпера button"
if command -v ucode >/dev/null 2>&1; then
    ucode -c "$UCODE" || fail "ucode: синтаксис плагина rpcd"
else
    echo "NOTE: ucode отсутствует — проверка синтаксиса rpcd пропущена (выполняется на роутере)"
fi
grep -q "'require view';" "$VIEW" || fail "view: нет require view"
grep -q 'const HiawanView = view.extend({' "$VIEW" || fail "view: класс не наследует View"
grep -q 'Object.setPrototypeOf(HiawanView, view)' "$VIEW" || fail "view: нет явной связки прототипа"
python3 - "$ROOT/usr/share/luci/menu.d/luci-app-hiawan.json" <<'PY2' || fail "menu: нужен alias + две view-вкладки"
import json, sys
d = json.load(open(sys.argv[1]))
assert d["admin/services/hiawan"]["action"]["type"] == "alias"
assert d["admin/services/hiawan/overview"]["action"]["path"] == "hiawan/app4"
assert d["admin/services/hiawan/hostlist"]["action"]["path"] == "hiawan/hostlist47"
assert d["admin/services/hiawan/plugins"]["action"]["path"] == "hiawan/plugins47"
PY2

# §5.6 ТЗ: в образе не должно быть luci-app-fptn, /etc/config/fptn,
# 99-fptn, fptn.init и «адаптера UCI↔JSON».
if grep -rniE 'luci-app-fptn|/etc/config/fptn|99-fptn|fptn\.init|uci.?adapter|UCI.?↔.?JSON' "$ROOT"; then
    fail "обнаружены запрещённые UCI/FPTN-артефакты"
fi

# ACL должен давать доступ только к ubus-объекту hiawan.
python3 - "$ACL" <<'PY' || fail "ACL: объект не hiawan"
import json, sys
d = json.load(open(sys.argv[1]))
for scope in ("read", "write"):
    ubus = d["luci-app-hiawan"][scope]["ubus"]
    assert set(ubus) == {"hiawan"}, ubus
PY

# Плагин должен экспортировать ровно объект hiawan и не выполнять
# произвольные команды: все вызовы идут через hiawan-ctl rpc.
grep -q 'return { hiawan: methods };' "$UCODE" || fail "ucode: нет экспорта hiawan"
python3 - "$UCODE" <<'PY' || fail "ucode: посторонний system/popen"
import sys
text = open(sys.argv[1]).read()
assert "system(" not in text
assert text.count("popen(") == 1, "только один popen"
assert "popen(cmd + " in text, "popen должен вызывать собранную команду"
assert "hiawan-ctl rpc " in text, "команда только через hiawan-ctl rpc"
PY

# Whitelist методов ctl, доступных из LuCI.
python3 - "$UCODE" <<'PY' || fail "ucode: метод вне whitelist"
import re, sys
text = open(sys.argv[1]).read()
called = set(re.findall(r"ctl\('([a-zA-Z0-9_.]+)'", text))
allowed = {
    "status", "diag", "spec.get", "spec.schema", "spec.validate", "spec.set",
    "apply.dryRun", "apply", "rollback", "get_logs", "events", "warp.up", "warp.down", "warp.config", "warp.config_save", "warp.config_edit", "awg.config_edit",
    "spec.apply", "snapshot.list", "snapshot.restore", "explain", "awg.import",
    "plugin.list", "awg.parse_conf", "zapret2.install", "zapret2.remove", "zapret2.status", "warp.profile_create", "warp.profile_delete", "fptn.up", "fptn.down", "fptn.install", "fptn.remove", "fptn.pkg_status", "fptn.token_delete", "fptn.check_network", "warp.install", "warp.remove", "warp.pkg_status", "warp.profile_status", "awg.install", "awg.remove", "awg.pkg_status", "route.test", "logs.save", "logs.clear", "awg.delete", "awg.up", "awg.down", "awg.status", "dns.test", "zapret2.list_files", "zapret2.list_get", "zapret2.list_save", "zapret2.autolists_get", "zapret2.autolists_set", "zapret2.autolists_remove",
    "list.get", "list.exists", "list.save", "list.fetch_url", "list.delete", "targets.list",
}
extra = called - allowed
assert not extra, extra
PY

# Проверка собранного .apk (опционально: LUCI_APK=/path/to/luci-app-hiawan.apk).
if [ -n "${LUCI_APK:-}" ] && [ -f "$LUCI_APK" ]; then
    APK_BIN=${APK_BIN:-/home/vasek/zapret2-mipsel/openwrt-sdk-25.12.6-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64/staging_dir/host/bin/apk}
    if [ -x "$APK_BIN" ]; then
        if "$APK_BIN" adbdump "$LUCI_APK" 2>/dev/null | grep -E 'luci-app-fptn|/etc/config/fptn|99-fptn'; then
            fail "apk: запрещённые legacy-артефакты"
        fi
        echo "OK: .apk не содержит legacy-артефактов"
    fi
fi

echo "OK: LuCI-пакет (JSON-only, ubus hiawan) корректен"
