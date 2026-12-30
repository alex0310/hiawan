#
# Hiawan — OpenWrt 25.12 (kernel 6.12, apk) с сохранением userspace-совместимости
# с 24.10 (kernel 6.6, opkg). Статические musl-бинарники steerd/ctl не требуют
# пересборки между ветками; kmod собирается строго под заголовки целевого ядра
# (6.6 для 24.10, 6.12 для 25.12).
#
include $(TOPDIR)/rules.mk

PKG_NAME:=hiawan
PKG_VERSION:=0.9.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

# Путь к исходникам/пресобранным артефактам репозитория hiawan (локальная сборка).
# По умолчанию — /home/vasek/hiawan; можно переопределить: make package/hiawan/compile HIAWAN_SRC=...
HIAWAN_SRC?=/home/vasek/hiawan
RUST_TARGET:=aarch64-unknown-linux-musl
PREBUILT_STEERD:=$(HIAWAN_SRC)/target/$(RUST_TARGET)/release/hiawan-steerd
PREBUILT_CTL:=$(HIAWAN_SRC)/target/$(RUST_TARGET)/release/hiawan-ctl
PREBUILT_MASQUE:=$(HIAWAN_SRC)/target/$(RUST_TARGET)/release/hiawan-masque
PREBUILT_PLUGIN_DNSD:=$(HIAWAN_SRC)/target/$(RUST_TARGET)/release/plugin-dnsd
PREBUILT_PLUGIN_FPTN:=$(HIAWAN_SRC)/target/$(RUST_TARGET)/release/plugin-fptn
PREBUILT_FPTN_PROBE:=$(HIAWAN_SRC)/target/$(RUST_TARGET)/release/fptn-tcp-probe
PREBUILT_PLUGIN_BOX:=$(HIAWAN_SRC)/target/$(RUST_TARGET)/release/plugin-box
PREBUILT_PLUGIN_AWG:=$(HIAWAN_SRC)/target/$(RUST_TARGET)/release/plugin-awg
PREBUILT_KMOD:=$(HIAWAN_SRC)/kmod/hiawan.ko

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/kernel.mk

define Package/hiawan-steerd
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Hiawan steerd daemon
  URL:=https://github.com/hiawan/hiawan
  # Статический musl-бинарник: libnetfilter-queue/libmnl/zlib/ca-bundle не нужны как .so.
  # hiawan-ctl нужен init-скрипту для emit-nft/warp down; зависимость в эту
  # сторону (а не ctl->steerd) исключает цикл и гарантирует порядок установки.
  DEPENDS:=+hiawan-ctl +nftables +kmod-nft-queue +kmod-nft-netdev +ip-full +curl
endef

define Package/hiawan-steerd/description
  Userspace-демон классификации трафика: ctmark/fwmark, DNS-кэш, genl к kmod-hiawan,
  TCP 127.0.0.1:9842 для метрик. Без TLS/QUIC-стека в самом демоне.
endef

define Package/hiawan-ctl
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Hiawan control CLI
  DEPENDS:=+ip-full +nftables +ca-bundle +curl
endef

define Package/hiawan-ctl/description
  CLI: emit-nft / emit-ip-rules / logs / warp register|up|down|status|scan,
  warp masque register|up|down|probe|status,
  автоопределение apk(25.12) / opkg(24.10).
endef

define Package/hiawan-masque
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Hiawan MASQUE tunnel (CONNECT-IP over HTTP/3)
  DEPENDS:=+kmod-tun +ip-full +nftables
endef

define Package/hiawan-masque/description
  Демон MASQUE для Cloudflare WARP: QUIC v1 / TLS 1.3 со SPKI-пином,
  TUN-устройство, датаграммы CONNECT-IP (RFC 9484). Запускается из
  `hiawan-ctl warp masque up --apply`.
endef

define Package/hiawan-plugin-dnsd
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Hiawan DNS forwarder plugin
  DEPENDS:=+ca-bundle
endef

define Package/hiawan-plugin-dnsd/description
  Резидентный DNS-forwarder (Do53/DoT/DoH) для hiawan-steerd.
  Использует системный CA bundle для TLS upstream.
endef

define Package/hiawan-plugin-fptn
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Hiawan FPTN plugin
  DEPENDS:=+ca-bundle +kmod-tun
endef

define Package/hiawan-plugin-fptn/description
  Резидентный FPTN tunnel plugin для hiawan-steerd.
  Использует системный CA bundle для TLS к VPN-шлюзу.
endef

define Package/hiawan-plugin-box
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Hiawan box proxy plugin
  DEPENDS:=+ca-bundle
endef

define Package/hiawan-plugin-box/description
  Резидентный плагин vless/trojan/shadowsocks/socks5/http с единым JSON-RPC.
  Лёгкий срез — встроенный SOCKS5, тяжёлый — враппер над xray/sing-box.
endef

define Package/hiawan-plugin-awg
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Hiawan AWG/WireGuard kmod configurator
  DEPENDS:=+ip-full +kmod-wireguard
endef

define Package/hiawan-plugin-awg/description
  Короткоживущий конфигуратор (≤2 с) строго над kmod-wireguard/kmod-amneziawg.
  userspace-fallback отсутствует; kmod-amneziawg ставится из внешнего feed
  2Grey/awg-openwrt и включается опцией CONFIG_PACKAGE_kmod-amneziawg.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(HIAWAN_SRC)/kmod $(PKG_BUILD_DIR)/kmod
	$(CP) $(HIAWAN_SRC)/include $(PKG_BUILD_DIR)/include
endef

# Userspace собирается заранее (static musl, stripped) в репозитории hiawan:
#   cargo build --release --target aarch64-unknown-linux-musl -p hiawan-steerd -p hiawan-ctl -p hiawan-masque --bins
# kmod-hiawan собирается как KernelPackage под заголовки целевого ядра 6.6/6.12.
define Build/Compile
	:
endef

define Package/hiawan-steerd/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PREBUILT_STEERD) $(1)/usr/sbin/hiawan-steerd
	$(INSTALL_BIN) ./files/hiawan-fptn-firewall $(1)/usr/sbin/hiawan-fptn-firewall
	$(INSTALL_BIN) ./files/hiawan-cleanup $(1)/usr/sbin/hiawan-cleanup
	$(INSTALL_BIN) ./files/hiawan-plugin-pkg $(1)/usr/sbin/hiawan-plugin-pkg
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/hiawan.init $(1)/etc/init.d/hiawan
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/hiawan.config $(1)/etc/config/hiawan
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/hiawan.hotplug $(1)/etc/hotplug.d/iface/95-hiawan
	$(INSTALL_DIR) $(1)/etc/hiawan
	$(INSTALL_DATA) ./files/spec.json $(1)/etc/hiawan/spec.json
	chmod 0600 $(1)/etc/hiawan/spec.json
	$(INSTALL_DIR) $(1)/run/hiawan
	$(INSTALL_DIR) $(1)/usr/share/hiawan/nftables.d
	$(INSTALL_DATA) ./files/hiawan.nft $(1)/usr/share/hiawan/nftables.d/
endef

define Package/hiawan-ctl/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PREBUILT_CTL) $(1)/usr/bin/hiawan-ctl
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/install.sh $(1)/usr/sbin/hiawan-install
endef

define Package/hiawan-masque/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PREBUILT_MASQUE) $(1)/usr/sbin/hiawan-masque
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/hiawan.masque.init $(1)/etc/init.d/hiawan-masque
endef

define Package/hiawan-plugin-dnsd/install
	$(INSTALL_DIR) $(1)/usr/libexec/hiawan
	$(INSTALL_BIN) $(PREBUILT_PLUGIN_DNSD) $(1)/usr/libexec/hiawan/plugin-dnsd
	$(INSTALL_DATA) $(HIAWAN_SRC)/plugins/plugin-dnsd/plugin.json $(1)/usr/libexec/hiawan/plugin-dnsd.json
	[ ! -f $(PREBUILT_PLUGIN_DNSD).minisig ] || $(INSTALL_DATA) $(PREBUILT_PLUGIN_DNSD).minisig $(1)/usr/libexec/hiawan/plugin-dnsd.minisig
	[ ! -f $(PREBUILT_PLUGIN_DNSD).json.minisig ] || $(INSTALL_DATA) $(PREBUILT_PLUGIN_DNSD).json.minisig $(1)/usr/libexec/hiawan/plugin-dnsd.json.minisig
endef

define Package/hiawan-plugin-fptn/install
	$(INSTALL_DIR) $(1)/usr/libexec/hiawan
	$(INSTALL_BIN) $(PREBUILT_PLUGIN_FPTN) $(1)/usr/libexec/hiawan/plugin-fptn
	$(INSTALL_DATA) $(HIAWAN_SRC)/plugins/plugin-fptn/plugin.json $(1)/usr/libexec/hiawan/plugin-fptn.json
	[ ! -f $(PREBUILT_PLUGIN_FPTN).minisig ] || $(INSTALL_DATA) $(PREBUILT_PLUGIN_FPTN).minisig $(1)/usr/libexec/hiawan/plugin-fptn.minisig
	[ ! -f $(PREBUILT_PLUGIN_FPTN).json.minisig ] || $(INSTALL_DATA) $(PREBUILT_PLUGIN_FPTN).json.minisig $(1)/usr/libexec/hiawan/plugin-fptn.json.minisig
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PREBUILT_FPTN_PROBE) $(1)/usr/bin/fptn-tcp-probe
endef

define Package/hiawan-plugin-box/install
	$(INSTALL_DIR) $(1)/usr/libexec/hiawan
	$(INSTALL_BIN) $(PREBUILT_PLUGIN_BOX) $(1)/usr/libexec/hiawan/plugin-box
	$(INSTALL_DATA) $(HIAWAN_SRC)/plugins/plugin-box/plugin.json $(1)/usr/libexec/hiawan/plugin-box.json
	[ ! -f $(PREBUILT_PLUGIN_BOX).minisig ] || $(INSTALL_DATA) $(PREBUILT_PLUGIN_BOX).minisig $(1)/usr/libexec/hiawan/plugin-box.minisig
	[ ! -f $(PREBUILT_PLUGIN_BOX).json.minisig ] || $(INSTALL_DATA) $(PREBUILT_PLUGIN_BOX).json.minisig $(1)/usr/libexec/hiawan/plugin-box.json.minisig
endef

define Package/hiawan-plugin-awg/install
	$(INSTALL_DIR) $(1)/usr/libexec/hiawan
	$(INSTALL_BIN) $(PREBUILT_PLUGIN_AWG) $(1)/usr/libexec/hiawan/plugin-awg
	$(INSTALL_DATA) $(HIAWAN_SRC)/plugins/awg/plugin.json $(1)/usr/libexec/hiawan/plugin-awg.json
	[ ! -f $(PREBUILT_PLUGIN_AWG).minisig ] || $(INSTALL_DATA) $(PREBUILT_PLUGIN_AWG).minisig $(1)/usr/libexec/hiawan/plugin-awg.minisig
	[ ! -f $(PREBUILT_PLUGIN_AWG).json.minisig ] || $(INSTALL_DATA) $(PREBUILT_PLUGIN_AWG).json.minisig $(1)/usr/libexec/hiawan/plugin-awg.json.minisig
endef

define Package/hiawan-steerd/conffiles
/etc/config/hiawan
/etc/hiawan/spec.json
endef

define Package/hiawan-steerd/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/hiawan enable
exit 0
endef

# --- kmod-hiawan (Linux 6.6 / 6.12) -----------------------------------------
define KernelPackage/hiawan
  SUBMENU:=Network Support
  TITLE:=Hiawan thin netfilter hook (genl)
  KCONFIG:=CONFIG_NF_CONNTRACK=y CONFIG_NETFILTER=y CONFIG_NF_CONNTRACK_MARK=y
  FILES:=$(PKG_BUILD_DIR)/kmod/hiawan.ko
  AUTOLOAD:=$(call AutoLoad,90,hiawan)
  DEPENDS:=+kmod-nft-queue +kmod-nft-netdev +kmod-nfnetlink
endef

define KernelPackage/hiawan/description
  Тонкий хук NF_INET_PRE_ROUTING/LOCAL_OUT: не хранит таблиц потоков, работает
  только с ct->mark и отправляет первые пакеты в steerd через HIAWAN_GENL.
  Собирается под заголовки ядра 6.6 и 6.12 (nf_ct_* API).
endef

define Build/Compile/kmod
	$(MAKE) -C "$(LINUX_DIR)" \
		M="$(PKG_BUILD_DIR)/kmod" \
		ARCH="$(LINUX_KARCH)" \
		CROSS_COMPILE="$(TARGET_CROSS)" \
		EXTRA_CFLAGS="-Wall -Wextra -Werror" \
		modules
endef

$(eval $(call BuildPackage,hiawan-steerd))
$(eval $(call BuildPackage,hiawan-ctl))
$(eval $(call BuildPackage,hiawan-masque))
$(eval $(call BuildPackage,hiawan-plugin-dnsd))
$(eval $(call BuildPackage,hiawan-plugin-fptn))
$(eval $(call BuildPackage,hiawan-plugin-box))
$(eval $(call BuildPackage,hiawan-plugin-awg))
$(eval $(call KernelPackage,hiawan))
