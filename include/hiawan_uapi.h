/*
 * Hiawan UAPI — общий контракт ядра (kmod-hiawan, Linux 6.12) и userspace
 * (hiawan-steerd). Значения ДОЛЖНЫ совпадать с crates/hiawan-steerd/src/genl.rs
 * и crates/hiawan-core/src/mark.rs; это проверяется unit-тестами.
 */
#ifndef _HIAWAN_UAPI_H
#define _HIAWAN_UAPI_H

#define HIAWAN_GENL_NAME    "HIAWAN_GENL"
#define HIAWAN_GENL_VERSION 1

/* Команды Generic Netlink. */
enum hiawan_cmd {
    HIAWAN_CMD_UNSPEC = 0,
    HIAWAN_CMD_REGISTER = 1,      /* userspace -> kernel: запомнить portid */
    HIAWAN_CMD_PACKET_EVENT = 2,  /* kernel -> userspace: пакет на анализ */
    HIAWAN_CMD_SET_VERDICT = 3,   /* userspace -> kernel: обновить ct->mark */
    __HIAWAN_CMD_MAX,
};
#define HIAWAN_CMD_MAX (__HIAWAN_CMD_MAX - 1)

/* Атрибуты. */
enum hiawan_attr {
    HIAWAN_ATTR_UNSPEC = 0,
    HIAWAN_ATTR_CT_ID = 1,        /* u32, nf_ct_get_id() */
    HIAWAN_ATTR_PACKET_NUM = 2,   /* u8 */
    HIAWAN_ATTR_PAYLOAD = 3,      /* binary, <= HIAWAN_MAX_INSPECT_BYTES */
    HIAWAN_ATTR_ROUTE_ID = 4,     /* u8  -> биты 16..23 */
    HIAWAN_ATTR_DPI_TAG = 5,      /* u8  -> биты 24..29 */
    HIAWAN_ATTR_FLAGS = 6,        /* u8  -> HIAWAN_BYPASS/HIAWAN_DROP */
    HIAWAN_ATTR_SRC_IP = 7,       /* 4/16 байт */
    HIAWAN_ATTR_DST_IP = 8,
    HIAWAN_ATTR_SRC_PORT = 9,     /* u16 */
    HIAWAN_ATTR_DST_PORT = 10,
    HIAWAN_ATTR_L4_PROTO = 11,    /* u8 */
    HIAWAN_ATTR_L3_FAMILY = 12,   /* u8: 2 = AF_INET, 10 = AF_INET6 */
    __HIAWAN_ATTR_MAX,
};
#define HIAWAN_ATTR_MAX (__HIAWAN_ATTR_MAX - 1)

/* Жёсткая битовая карта ctmark (синхронно с mark.rs / hiawan_mark.h). */
#define HIAWAN_MARK_MASK      0xFFFF0000u
#define HIAWAN_OPENWRT_MASK   0x0000FFFFu
#define HIAWAN_ROUTE_MASK     0x00FF0000u
#define HIAWAN_TAG_MASK       0x0F000000u
/* 0x10000000: bit 30 reserved for zapret/zapret2 desync_mark. */
#define HIAWAN_BYPASS_BIT     0x10000000u
#define HIAWAN_DROP_BIT       0x80000000u
#define HIAWAN_ROUTE_SHIFT    16
#define HIAWAN_TAG_SHIFT      24
#define HIAWAN_FWMARK_KEEP    0xFF00FFFFu
/* SO_MARK сокета MASQUE/WG: младшие 16 бит, не трогаем Owned-биты Hiawan. */
#define HIAWAN_TUNNEL_SOCKET_FWMARK 0x00008000u

/* Счётчик пакетов потока (биты 24..27) используется ТОЛЬКО до вердикта;
 * после HIAWAN_CMD_SET_VERDICT эти биты отдаются под DPI Tag (тоже 24..27). */
#define HIAWAN_INSPECT_COUNTER_MASK 0x0F000000u
#define HIAWAN_INSPECT_COUNTER_SHIFT 24
#define HIAWAN_MAX_INSPECT_PACKETS 5
#define HIAWAN_MAX_INSPECT_BYTES   1500

/* Флаги вердикта (младшие биты атрибута FLAGS). */
#define HIAWAN_VERDICT_BYPASS 0x01u
#define HIAWAN_VERDICT_DROP   0x02u

#define HIAWAN_NF_PRIORITY (NF_IP_PRI_MANGLE + 1)

#endif /* _HIAWAN_UAPI_H */
