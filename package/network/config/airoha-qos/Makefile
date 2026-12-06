# SPDX-License-Identifier: GPL-2.0-or-later
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=airoha-qos
PKG_VERSION:=0.1.0
PKG_RELEASE:=2
PKG_LICENSE:=GPL-2.0-or-later
PKG_LICENSE_FILES:=COPYING
PKG_MAINTAINER:=dwzcna

include $(INCLUDE_DIR)/package.mk

define KernelPackage/airoha-dpi
  SUBMENU:=Network Support
  TITLE:=Airoha AN7581 flow classification
  DEPENDS:=@TARGET_airoha_an7581 +kmod-nf-conntrack +kmod-nf-flow +kmod-crypto-sha256
  FILES:=$(PKG_BUILD_DIR)/airoha-dpi.ko
endef

define Package/airoha-qos
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Airoha AN7581 hardware QoS service
  DEPENDS:=@TARGET_airoha_an7581 +kmod-airoha-dpi +tc-full +kmod-sched-core +kmod-sched-ets +kmod-nft-offload +nftables-json +ucode +ucode-mod-fs +ucode-mod-uci +flock +jshn
endef

define Package/airoha-qos/conffiles
/etc/config/airoha_qos
endef

define Build/Prepare
	$(call Build/Prepare/Default)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	+$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

define Package/airoha-qos/install
	$(CP) ./files/* $(1)/
endef

define Package/airoha-qos/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/airoha-qos stop
exit 0
endef

$(eval $(call KernelPackage,airoha-dpi))
$(eval $(call BuildPackage,airoha-qos))
