# Локальная сборка kmod-hiawan (заголовки ядра OpenWrt 24.10 / 6.6 или 25.12 / 6.12).
KDIR ?= $(LINUX_DIR)
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) EXTRA_CFLAGS="-Wall -Wextra -Werror" modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

install:
	$(MAKE) -C $(KDIR) M=$(PWD) modules_install
