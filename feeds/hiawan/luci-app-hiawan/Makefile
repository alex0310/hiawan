#
# LuCI-панель Hiawan. Модель «только JSON»: /etc/hiawan/spec.json —
# единственный источник истины. Адаптер UCI↔JSON и сторонняя FPTN-панель
# запрещены ТЗ (§5.6, итерация «только JSON»).
#
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for Hiawan
LUCI_DEPENDS:=+luci-base +rpcd-mod-ucode +hiawan-ctl
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-hiawan
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE

include $(TOPDIR)/feeds/luci/luci.mk

# ckz: PKG_LICENSE_FILES выше — файл из корня репозитория; для сборки через
# локальный apk-пакетчик (tools/build-apks.sh) используется files/.
