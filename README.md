# Hiawan - OpenWRT (beta версия)
Ядро маршрутизации для маломощных роутеров OpenWrt, демон `steerd`, подписанные плагины-процессы, локальные Prometheus-метрики.

## Жёсткая битовая карта (32 бита)

| Маска | Биты | Назначение | Кто пишет |
|---|---|---|---|
| `0x0000FFFF` | 0..15 | **OpenWrt**: `mwan3`, `qosify`, `banip` | только OpenWrt, **Hiawan не трогает** |
| `0x00FF0000` | 16..23 (`>> 16`) | Routing Target ID: 0 = wan, 1 = WARP, 2..255 = туннели | `steerd` → `ctmark`, nftables → `fwmark` |
| `0x0F000000` | 24..27 (`>> 24`) | Service / DPI Tag (`steerd`, `kmod-*`) | `steerd` |
| `0x10000000` | 28 | Bypass / Analyzed: классификация завершена | `steerd` |
| `0x60000000` | 29..30 | **зарезервировано**, Hiawan не пишет | — |
| `0x80000000` | 31 | Drop / Reject: блокировать в ядре | `steerd` |
| `0xFFFF0000` | 16..31 | маска владения Hiawan | — |

Бит 30 (`0x40000000`) намеренно не используется, так как zapret/zapret2 по умолчанию
ставят `desync_mark=0x40000000` (и `desync_mark_postnat=0x20000000`, бит 29)
в `ct mark`/`meta mark`.

## 💻 Установка

Подключитесь к роутеру по SSH и выполните:

```sh
wget -qO- https://raw.githubusercontent.com/alex0310/hiawan/main/install-hiawan.sh | sh
```

Установщик скачает архив для вашей версии OpenWrt и архитектуры, проверит
SHA256SUMS и подписи APK, установит минимальный набор пакетов
(`hiawan-steerd`, `hiawan-ctl`, `hiawan-plugin-dnsd`, `kmod-hiawan` и
`luci-app-hiawan` при наличии `luci-base`) и запустит службу.

## 📦 Поддерживаемые платформы

- `mipsel_24kc` (`ramips/mt76x8`): OpenWrt 24.10.5–24.10.8, 25.12.5–25.12.7
- `aarch64_cortex-a53` (`mediatek/filogic`): OpenWrt 24.10.5–24.10.8, 25.12.5–25.12.7
- `kmod-hiawan` для ядер: `6.6.119`, `6.6.127`, `6.6.141`, `6.6.144`,
  `6.12.94`, `6.12.112`, `6.12.122`

## 🔑 Ключ подписи APK (OpenWrt 25.12)

Пакеты APK подписаны ключом zapret2. Установщик скачивает и кладёт ключ в
`/etc/apk/keys/` автоматически. При ручной установке сделайте это сами:

```sh
wget -O /etc/apk/keys/zapret2-apk-key.pem \
  https://github.com/alex0310/hiawan/releases/download/v0.9.0/zapret2-apk-key.pem
```

После этого локальные пакеты можно ставить с проверкой подписи, без
`--allow-untrusted`.

## 🗑 Удаление

Подключитесь к роутеру по SSH и выполните:

```sh
wget -qO- https://raw.githubusercontent.com/alex0310/hiawan/main/uninstall-hiawan.sh | sh -s -- --yes
```

Скрипт остановит службы, очистит правила nftables/маршруты/интерфейсы и удалит
пакеты Hiawan. Конфигурация и секреты в `/etc/hiawan` по умолчанию сохраняются.

Удалить также конфигурацию, секреты и профили:

```sh
wget -qO- https://raw.githubusercontent.com/alex0310/hiawan/main/uninstall-hiawan.sh | sh -s -- --purge --yes
```

Посмотреть план удаления без изменений:

```sh
wget -qO- https://raw.githubusercontent.com/alex0310/hiawan/main/uninstall-hiawan.sh | sh -s -- --dry-run
```

Общие зависимости OpenWrt (`nftables`, `ip-full`, `ca-bundle` и т.п.) и ключ
`zapret2-apk-key.pem` не удаляются, если используется Zapret2.
