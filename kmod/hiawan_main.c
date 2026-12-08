// SPDX-License-Identifier: GPL-3.0-only
/*
 * kmod-hiawan — тонкий Netfilter-хук для Linux 6.12 / OpenWrt 25.12 (§23).
 *
 * НЕ хранит собственной hash-таблицы потоков: состояние — в nf_conntrack
 * через ct->mark по жёсткой битовой карте Hiawan. Первые N пакетов
 * неклассифицированного потока уходят в userspace (hiawan-steerd) по genl,
 * вердикт возвращается и атомарно обновляет ct->mark.
 *
 * Сборка ТОЛЬКО под заголовки 6.12 OpenWrt SDK:
 *   make -C "$(LINUX_DIR)" M="$(PWD)" modules
 * В этом окружении заголовков 6.12 нет — модуль НЕ компилировался здесь,
 * что явно отмечено в docs/kernel-module.md.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <uapi/linux/netfilter/nf_conntrack_common.h>
#include <net/netlink.h>
#include <net/genetlink.h>
#include "../include/hiawan_uapi.h"

/* Counter (24..27) lives in the same field as DPI tag; valid only before
 * verdict sets BYPASS/DROP. BYPASS moved to bit 28 to avoid zapret2 0x40000000. */
#define HIAWAN_INSPECT_SHIFT HIAWAN_TAG_SHIFT
#define HIAWAN_INSPECT_MASK HIAWAN_INSPECT_COUNTER_MASK

static u32 hiawan_portid;          /* 0 = fail-open */
static unsigned int hiawan_pkt_seq;
static atomic_t hiawan_dropped = ATOMIC_INIT(0);

/* --- Generic Netlink ---------------------------------------------------- */

enum hiawan_nl_attr {
    HIAWAN_NL_UNSPEC = 0,
    HIAWAN_NL_CT_ID = HIAWAN_ATTR_CT_ID,
    HIAWAN_NL_PACKET_NUM = HIAWAN_ATTR_PACKET_NUM,
    HIAWAN_NL_PAYLOAD = HIAWAN_ATTR_PAYLOAD,
    HIAWAN_NL_ROUTE_ID = HIAWAN_ATTR_ROUTE_ID,
    HIAWAN_NL_DPI_TAG = HIAWAN_ATTR_DPI_TAG,
    HIAWAN_NL_FLAGS = HIAWAN_ATTR_FLAGS,
    HIAWAN_NL_SRC_IP = HIAWAN_ATTR_SRC_IP,
    HIAWAN_NL_DST_IP = HIAWAN_ATTR_DST_IP,
    HIAWAN_NL_SRC_PORT = HIAWAN_ATTR_SRC_PORT,
    HIAWAN_NL_DST_PORT = HIAWAN_ATTR_DST_PORT,
    HIAWAN_NL_L4_PROTO = HIAWAN_ATTR_L4_PROTO,
    HIAWAN_NL_L3_FAMILY = HIAWAN_ATTR_L3_FAMILY,
    __HIAWAN_NL_MAX,
};

static const struct nla_policy hiawan_nl_policy[__HIAWAN_NL_MAX] = {
    [HIAWAN_NL_CT_ID]      = { .type = NLA_U32 },
    [HIAWAN_NL_PACKET_NUM] = { .type = NLA_U8 },
    [HIAWAN_NL_PAYLOAD]    = { .type = NLA_BINARY,
                               .len = HIAWAN_MAX_INSPECT_BYTES },
    [HIAWAN_NL_ROUTE_ID]   = { .type = NLA_U8 },
    [HIAWAN_NL_DPI_TAG]    = { .type = NLA_U8 },
    [HIAWAN_NL_FLAGS]      = { .type = NLA_U8 },
    [HIAWAN_NL_SRC_IP]     = { .type = NLA_BINARY, .len = 16 },
    [HIAWAN_NL_DST_IP]     = { .type = NLA_BINARY, .len = 16 },
    [HIAWAN_NL_SRC_PORT]   = { .type = NLA_U16 },
    [HIAWAN_NL_DST_PORT]   = { .type = NLA_U16 },
    [HIAWAN_NL_L4_PROTO]   = { .type = NLA_U8 },
    [HIAWAN_NL_L3_FAMILY]  = { .type = NLA_U8 },
};

/* Поиск nf_conn по 5-tuple + проверка nf_ct_get_id (защита от переиспользования
 * порта старым соединением). Возвращает ct с взятой ссылкой или NULL. */
static struct nf_conn *hiawan_find_ct(u32 ct_id, u8 family,
                                      const u8 *src, const u8 *dst,
                                      __be16 sport, __be16 dport, u8 proto)
{
    struct nf_conntrack_tuple tuple, reply;
    struct nf_conntrack_tuple_hash *h;
    struct nf_conn *ct;

    memset(&tuple, 0, sizeof(tuple));
    tuple.src.l3num = family;
    tuple.dst.protonum = proto;
    tuple.src.u.tcp.port = sport;
    tuple.dst.u.tcp.port = dport;
    if (family == NFPROTO_IPV4) {
        memcpy(&tuple.src.u3.ip, src, 4);
        memcpy(&tuple.dst.u3.ip, dst, 4);
    } else {
        memcpy(&tuple.src.u3.ip6, src, 16);
        memcpy(&tuple.dst.u3.ip6, dst, 16);
    }
    nf_ct_invert_tuple(&reply, &tuple);
    h = nf_conntrack_find_get(&init_net, &nf_ct_zone_dflt, &tuple);
    if (!h) {
        pr_warn_ratelimited("hiawan: ct %u не найден по 5-tuple (fam=%u proto=%u sport=%u dport=%u)\n",
                            ct_id, family, proto, ntohs(sport), ntohs(dport));
        return NULL;
    }
    ct = nf_ct_tuplehash_to_ctrack(h);
    if (nf_ct_get_id(ct) != ct_id) {
        pr_warn_ratelimited("hiawan: ct id не совпал: запрошен %u, найден %u\n",
                            ct_id, nf_ct_get_id(ct));
        nf_ct_put(ct);
        return NULL;
    }
    return ct;
}

static int hiawan_cmd_register(struct sk_buff *skb, struct genl_info *info)
{
    WRITE_ONCE(hiawan_portid, info->snd_portid);
    pr_info("hiawan: steerd registered (portid=%u)\n", hiawan_portid);
    return 0;
}

static int hiawan_cmd_set_verdict(struct sk_buff *skb, struct genl_info *info)
{
    struct nlattr *attrs[__HIAWAN_NL_MAX];
    u32 old, new, ct_id;
    u8 route, tag, flags;
    struct nf_conn *ct;
    u8 saddr[16] = { 0 }, daddr[16] = { 0 };
    __be16 sport = 0, dport = 0;
    u8 proto = IPPROTO_TCP, family = NFPROTO_IPV4;

    if (!info->attrs[HIAWAN_NL_CT_ID])
        return -EINVAL;
    memset(attrs, 0, sizeof(attrs));
    attrs[HIAWAN_NL_CT_ID] = info->attrs[HIAWAN_NL_CT_ID];
    attrs[HIAWAN_NL_ROUTE_ID] = info->attrs[HIAWAN_NL_ROUTE_ID];
    attrs[HIAWAN_NL_DPI_TAG] = info->attrs[HIAWAN_NL_DPI_TAG];
    attrs[HIAWAN_NL_FLAGS] = info->attrs[HIAWAN_NL_FLAGS];
    attrs[HIAWAN_NL_SRC_IP] = info->attrs[HIAWAN_NL_SRC_IP];
    attrs[HIAWAN_NL_DST_IP] = info->attrs[HIAWAN_NL_DST_IP];
    attrs[HIAWAN_NL_SRC_PORT] = info->attrs[HIAWAN_NL_SRC_PORT];
    attrs[HIAWAN_NL_DST_PORT] = info->attrs[HIAWAN_NL_DST_PORT];
    attrs[HIAWAN_NL_L4_PROTO] = info->attrs[HIAWAN_NL_L4_PROTO];
    attrs[HIAWAN_NL_L3_FAMILY] = info->attrs[HIAWAN_NL_L3_FAMILY];
    ct_id = nla_get_u32(attrs[HIAWAN_NL_CT_ID]);
    route = attrs[HIAWAN_NL_ROUTE_ID] ? nla_get_u8(attrs[HIAWAN_NL_ROUTE_ID]) : 0;
    tag = attrs[HIAWAN_NL_DPI_TAG] ? nla_get_u8(attrs[HIAWAN_NL_DPI_TAG]) : 0;
    flags = attrs[HIAWAN_NL_FLAGS] ? nla_get_u8(attrs[HIAWAN_NL_FLAGS]) : 0;
    if (attrs[HIAWAN_NL_L3_FAMILY])
        family = nla_get_u8(attrs[HIAWAN_NL_L3_FAMILY]);
    if (attrs[HIAWAN_NL_L4_PROTO])
        proto = nla_get_u8(attrs[HIAWAN_NL_L4_PROTO]);
    if (attrs[HIAWAN_NL_SRC_IP]) {
        unsigned int len = min_t(unsigned int, nla_len(attrs[HIAWAN_NL_SRC_IP]), 16);
        memcpy(saddr, nla_data(attrs[HIAWAN_NL_SRC_IP]), len);
    }
    if (attrs[HIAWAN_NL_DST_IP]) {
        unsigned int len = min_t(unsigned int, nla_len(attrs[HIAWAN_NL_DST_IP]), 16);
        memcpy(daddr, nla_data(attrs[HIAWAN_NL_DST_IP]), len);
    }
    if (attrs[HIAWAN_NL_SRC_PORT])
        sport = htons(nla_get_u16(attrs[HIAWAN_NL_SRC_PORT]));
    if (attrs[HIAWAN_NL_DST_PORT])
        dport = htons(nla_get_u16(attrs[HIAWAN_NL_DST_PORT]));

    ct = hiawan_find_ct(ct_id, family, saddr, daddr, sport, dport, proto);
    if (!ct)
        return -ENOENT;
    old = READ_ONCE(ct->mark);
    new = (old & HIAWAN_OPENWRT_MASK)
        | (((u32)route << HIAWAN_ROUTE_SHIFT) & HIAWAN_ROUTE_MASK)
        | (((u32)tag << HIAWAN_TAG_SHIFT) & HIAWAN_TAG_MASK)
        | ((flags & HIAWAN_VERDICT_BYPASS) ? HIAWAN_BYPASS_BIT : 0)
        | ((flags & HIAWAN_VERDICT_DROP) ? HIAWAN_DROP_BIT : 0);
    pr_info_ratelimited("hiawan: verdict ct=%u route=%u tag=%u flags=%u old=%08x new=%08x\n",
                        ct_id, route, tag, flags, old, new);
    WRITE_ONCE(ct->mark, new);
    nf_conntrack_event_cache(IPCT_MARK, ct);
    nf_ct_put(ct);
    return 0;
}

static const struct genl_ops hiawan_gnl_ops[] = {
    {
        .cmd = HIAWAN_CMD_REGISTER,
        .doit = hiawan_cmd_register,
        .flags = GENL_ADMIN_PERM,
    },
    {
        .cmd = HIAWAN_CMD_SET_VERDICT,
        .doit = hiawan_cmd_set_verdict,
        .flags = GENL_ADMIN_PERM,
    },
};

static struct genl_family hiawan_gnl_family __ro_after_init = {
    .name = HIAWAN_GENL_NAME,
    .version = HIAWAN_GENL_VERSION,
    /* Без policy ядро отклоняет ВСЕ атрибуты SET_VERDICT как -EINVAL. */
    .policy = hiawan_nl_policy,
    .maxattr = __HIAWAN_NL_MAX - 1,
    .module = THIS_MODULE,
    .ops = hiawan_gnl_ops,
    .n_ops = ARRAY_SIZE(hiawan_gnl_ops),
};

/* --- Отправка события в userspace ------------------------------------- */

static void hiawan_send_event(struct nf_conn *ct, u32 ct_id, u8 packet_num,
                              const struct nf_conntrack_tuple *tuple,
                              const u8 *payload, u16 payload_len)
{
    struct sk_buff *msg;
    void *hdr;
    u32 portid = READ_ONCE(hiawan_portid);
    const void *src, *dst;
    __be16 sport = 0, dport = 0;
    u8 family, addr_len;
    int rc;

    if (!portid)
        return;
    family = (u8)tuple->src.l3num;
    if (family == NFPROTO_IPV4) {
        src = &tuple->src.u3.ip;
        dst = &tuple->dst.u3.ip;
        addr_len = 4;
    } else {
        src = &tuple->src.u3.ip6;
        dst = &tuple->dst.u3.ip6;
        addr_len = 16;
    }
    if (tuple->dst.protonum == IPPROTO_TCP || tuple->dst.protonum == IPPROTO_UDP) {
        sport = tuple->src.u.tcp.port;
        dport = tuple->dst.u.tcp.port;
    }
    msg = genlmsg_new(NLMSG_GOODSIZE, GFP_ATOMIC);
    if (!msg) {
        atomic_inc(&hiawan_dropped);
        return;
    }
    hdr = genlmsg_put(msg, 0, hiawan_pkt_seq++, &hiawan_gnl_family, 0,
                      HIAWAN_CMD_PACKET_EVENT);
    if (!hdr) {
        nlmsg_free(msg);
        return;
    }
    if (nla_put_u32(msg, HIAWAN_NL_CT_ID, ct_id) ||
        nla_put_u8(msg, HIAWAN_NL_PACKET_NUM, packet_num) ||
        nla_put_u8(msg, HIAWAN_NL_L3_FAMILY, family) ||
        nla_put_u8(msg, HIAWAN_NL_L4_PROTO, tuple->dst.protonum) ||
        nla_put(msg, HIAWAN_NL_SRC_IP, addr_len, src) ||
        nla_put(msg, HIAWAN_NL_DST_IP, addr_len, dst) ||
        nla_put_u16(msg, HIAWAN_NL_SRC_PORT, ntohs(sport)) ||
        nla_put_u16(msg, HIAWAN_NL_DST_PORT, ntohs(dport)) ||
        (payload_len && nla_put(msg, HIAWAN_NL_PAYLOAD, payload_len, payload))) {
        nlmsg_free(msg);
        return;
    }
    genlmsg_end(msg, hdr);
    rc = genlmsg_unicast(&init_net, msg, portid);
    if (rc == -ECONNREFUSED || rc == -ESRCH)
        WRITE_ONCE(hiawan_portid, 0); /* демон закрыл сокет → fail-open */
}

/* --- Безопасное извлечение L4 payload ---------------------------------- */

static u16 hiawan_payload(const struct sk_buff *skb, u8 proto, u8 *out)
{
    const struct tcphdr *th;
    const struct udphdr *uh;
    unsigned int hlen, off, len;
    u8 buf[64];

    /* В NF_INET_LOCAL_OUT skb->data указывает на IP-заголовок, в
     * NF_INET_PRE_ROUTING — на L4. skb_transport_offset() корректен в обоих
     * случаях после парсинга conntrack. */
    off = skb_transport_offset(skb);
    if (proto == IPPROTO_TCP) {
        th = skb_header_pointer(skb, off, sizeof(*th), buf);
        if (!th)
            return 0;
        hlen = th->doff * 4;
        if (hlen < sizeof(*th))
            return 0;
        off += hlen;
        if (off >= skb->len)
            return 0; /* пустые ACK не инспектируем */
        len = min_t(u16, skb->len - off, HIAWAN_MAX_INSPECT_BYTES);
        if (!skb_header_pointer(skb, off, len, out))
            return 0;
        return len;
    }
    uh = skb_header_pointer(skb, off, sizeof(*uh), buf);
    if (!uh)
        return 0;
    off += sizeof(*uh);
    if (off >= skb->len)
        return 0;
    len = min_t(u16, skb->len - off, HIAWAN_MAX_INSPECT_BYTES);
    if (!skb_header_pointer(skb, off, len, out))
        return 0;
    return len;
}

/* --- Netfilter-хуки ---------------------------------------------------- */

/* 1500 байт инспектируемого payload на стеке дают кадр >1 КБ на mipsel
 * (-Wframe-larger-than); держим буфер в куче и явно освобождаем. При ошибке
 * выделения честно fail-open, без изменения ct->mark. */
static unsigned int hiawan_inspect(struct nf_conn *ct, u32 mark,
                                   struct sk_buff *skb, u8 proto,
                                   u32 ct_id, u8 counter)
{
    u8 *payload;
    u16 plen;
    u32 new;

    payload = kmalloc(HIAWAN_MAX_INSPECT_BYTES, GFP_ATOMIC);
    if (!payload)
        return NF_ACCEPT;
    plen = hiawan_payload(skb, proto, payload);
    if (plen)
        hiawan_send_event(ct, ct_id, counter + 1,
                          &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple,
                          payload, plen);
    kfree(payload);
    new = (mark & ~HIAWAN_INSPECT_MASK)
        | (((u32)(counter + 1) << HIAWAN_INSPECT_SHIFT) & HIAWAN_INSPECT_MASK);
    WRITE_ONCE(ct->mark, new);
    return NF_ACCEPT;
}

static unsigned int hiawan_hook(void *priv, struct sk_buff *skb,
                                const struct nf_hook_state *state)
{
    enum ip_conntrack_info ctinfo;
    struct nf_conn *ct;
    u32 mark, new;
    u8 counter, proto;

    ct = nf_ct_get(skb, &ctinfo);
    if (!ct || ctinfo == IP_CT_UNTRACKED)
        return NF_ACCEPT;
    if (READ_ONCE(skb->mark) & HIAWAN_BYPASS_BIT)
        return NF_ACCEPT;
    /* MASQUE/WG QUIC socket: even if nft is not loaded, never classify the
     * tunnel's own packets as route_id=1 (they would re-enter the TUN). */
    if (READ_ONCE(skb->mark) & HIAWAN_TUNNEL_SOCKET_FWMARK)
        return NF_ACCEPT;
    mark = READ_ONCE(ct->mark);
    if (mark & HIAWAN_DROP_BIT)
        return NF_DROP;
    if (mark & HIAWAN_BYPASS_BIT)
        return NF_ACCEPT;
    if (!READ_ONCE(hiawan_portid))
        return NF_ACCEPT; /* fail-open */

    /* Счётчик инспекций в битах 24..27 (до финального вердикта). */
    counter = (mark & HIAWAN_INSPECT_MASK) >> HIAWAN_INSPECT_SHIFT;
    if (counter >= HIAWAN_MAX_INSPECT_PACKETS) {
        new = (mark & ~HIAWAN_INSPECT_MASK) | HIAWAN_BYPASS_BIT;
        WRITE_ONCE(ct->mark, new);
        nf_conntrack_event_cache(IPCT_MARK, ct);
        return NF_ACCEPT;
    }
    proto = state->pf == NFPROTO_IPV4
        ? ip_hdr(skb)->protocol
        : ipv6_hdr(skb)->nexthdr;
    return hiawan_inspect(ct, mark, skb, proto,
                          nf_ct_get_id(ct), counter);
}

static const struct nf_hook_ops hiawan_hooks[] = {
    {
        .hook = hiawan_hook,
        .pf = NFPROTO_IPV4,
        .hooknum = NF_INET_PRE_ROUTING,
        .priority = NF_IP_PRI_MANGLE + 1,
    },
    {
        .hook = hiawan_hook,
        .pf = NFPROTO_IPV4,
        .hooknum = NF_INET_LOCAL_OUT,
        .priority = NF_IP_PRI_MANGLE + 1,
    },
    {
        .hook = hiawan_hook,
        .pf = NFPROTO_IPV6,
        .hooknum = NF_INET_PRE_ROUTING,
        .priority = NF_IP_PRI_MANGLE + 1,
    },
    {
        .hook = hiawan_hook,
        .pf = NFPROTO_IPV6,
        .hooknum = NF_INET_LOCAL_OUT,
        .priority = NF_IP_PRI_MANGLE + 1,
    },
};

static int __init hiawan_init(void)
{
    int rc;

    rc = genl_register_family(&hiawan_gnl_family);
    if (rc)
        return rc;
    rc = nf_register_net_hooks(&init_net, hiawan_hooks,
                               ARRAY_SIZE(hiawan_hooks));
    if (rc) {
        genl_unregister_family(&hiawan_gnl_family);
        return rc;
    }
    pr_info("hiawan: kmod loaded (kernel 6.12 API, fail-open)\n");
    return 0;
}

static void __exit hiawan_exit(void)
{
    nf_unregister_net_hooks(&init_net, hiawan_hooks, ARRAY_SIZE(hiawan_hooks));
    genl_unregister_family(&hiawan_gnl_family);
    WRITE_ONCE(hiawan_portid, 0);
    pr_info("hiawan: kmod unloaded (dropped events=%d)\n",
            atomic_read(&hiawan_dropped));
}

module_init(hiawan_init);
module_exit(hiawan_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("hiawan");
MODULE_DESCRIPTION("Hiawan thin netfilter hook (Linux 6.12 / OpenWrt 25.12)");
MODULE_VERSION("0.1.0");
