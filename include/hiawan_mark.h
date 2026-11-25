/*
 * Hiawan ctmark/fwmark bit map — C counterpart of
 * crates/hiawan-core/src/mark.rs (single source of truth).
 * For optional kmod-* kernel modules only. Values are verified against the
 * Rust constants by crates/hiawan-core/src/rules/tests.rs.
 */
#ifndef HIAWAN_MARK_H
#define HIAWAN_MARK_H

#include <stdbool.h>
#include <stdint.h>

#define HIAWAN_MARK_MASK 0xFFFF0000u
#define HIAWAN_OPENWRT_MASK 0x0000FFFFu
#define HIAWAN_ROUTE_MASK 0x00FF0000u
#define HIAWAN_TAG_MASK 0x0F000000u
/* 0x10000000: bit 30 is reserved for zapret/zapret2 desync_mark. */
#define HIAWAN_BYPASS_BIT 0x10000000u
#define HIAWAN_DROP_BIT 0x80000000u
#define HIAWAN_FWMARK_KEEP_MASK 0xFF00FFFFu
/* SO_MARK of WARP/WG/MASQUE sockets (lower 16 bits, never owned by Hiawan). */
#define HIAWAN_TUNNEL_SOCKET_FWMARK 0x00008000u
#define HIAWAN_LOCAL_OUTPUT_FWMARK 0xFF00FFFFu
#define HIAWAN_ROUTE_SHIFT 16
#define HIAWAN_TAG_SHIFT 24

/* 42-byte minisign-like layout: algorithm[2] | key_id[8] | pk[32]. */
struct hiawan_pubkey {
    uint8_t algorithm[2];
    uint8_t key_id[8];
    uint8_t pk[32];
};

/*
 * Safe modification of a mark: lower 16 bits (OpenWrt) are preserved,
 * Hiawan-owned bits 16..31 are rebuilt from scratch. `tag` is masked to
 * 4 bits so it can never touch Bypass/Drop.
 */
static inline uint32_t hiawan_apply_mark(uint32_t current_ctmark,
                                         uint8_t route_id, uint8_t tag,
                                         bool bypass, bool drop)
{
    uint32_t m = current_ctmark & HIAWAN_OPENWRT_MASK;
    m |= ((uint32_t)route_id << HIAWAN_ROUTE_SHIFT) & HIAWAN_ROUTE_MASK;
    m |= ((uint32_t)tag << HIAWAN_TAG_SHIFT) & HIAWAN_TAG_MASK;
    if (bypass) {
        m |= HIAWAN_BYPASS_BIT;
    }
    if (drop) {
        m |= HIAWAN_DROP_BIT;
    }
    return m;
}

#endif /* HIAWAN_MARK_H */
