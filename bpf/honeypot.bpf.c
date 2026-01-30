// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * honeypot.bpf.c - Honeypot XDP module for rswitch framework
 *
 * Detects access to guard IPs and handles them:
 *   - ARP requests to guard IPs -> Generate ARP reply (XDP_TX)
 *   - IP packets to guard IPs   -> Log event + drop or redirect to AF_XDP
 *   - Broadcast/Multicast       -> Ringbuf event (metadata only)
 *   - Normal traffic            -> Pass to next module
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP    0x0800
#define ETH_P_ARP   0x0806
#define ARPHRD_ETHER 1
#define ARPOP_REQUEST 1
#define ARPOP_REPLY   2
#define IPPROTO_TCP   6
#define IPPROTO_UDP   17
#define IPPROTO_ICMP  1

#include "rswitch_compat.h"
#include "honeypot_maps.h"

RS_DECLARE_MODULE(
    "honeypot",
    RS_HOOK_XDP_INGRESS,
    35,
    RS_FLAG_CREATES_EVENTS | RS_FLAG_MAY_REDIRECT,
    "Honeypot guard IP detection with in-kernel ARP reply"
);

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HP_MAX_GUARDS);
    __type(key, __be32);
    __type(value, __u8[6]);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} hp_guard_macs SEC(".maps");

static __always_inline int is_broadcast_mac(const __u8 *mac)
{
    return (mac[0] & mac[1] & mac[2] & mac[3] & mac[4] & mac[5]) == 0xff;
}

static __always_inline int is_multicast_mac(const __u8 *mac)
{
    return (mac[0] & 0x01) && !is_broadcast_mac(mac);
}

static __always_inline struct hp_guard_entry *
lookup_guard(__be32 ip)
{
    struct hp_guard_entry *entry;
    
    entry = bpf_map_lookup_elem(&hp_static_guards, &ip);
    if (entry)
        return entry;
    
    return bpf_map_lookup_elem(&hp_dynamic_guards, &ip);
}

static __always_inline int
is_whitelisted(const __u8 *mac)
{
    struct hp_whitelist_key key = {};
    
    __builtin_memcpy(key.mac, mac, 6);
    return bpf_map_lookup_elem(&hp_whitelist, &key) != NULL;
}

static __always_inline void
update_stats(__u32 ifindex, int field_offset)
{
    struct hp_stats *if_stats;
    
    if_stats = bpf_map_lookup_elem(&hp_stats_map, &ifindex);
    if (!if_stats) {
        struct hp_stats new_stats = {};
        bpf_map_update_elem(&hp_stats_map, &ifindex, &new_stats, BPF_NOEXIST);
        if_stats = bpf_map_lookup_elem(&hp_stats_map, &ifindex);
        if (!if_stats)
            return;
    }
    
    __u64 *counter = (__u64 *)if_stats + field_offset;
    __sync_fetch_and_add(counter, 1);
}

#define STATS_GUARD_HITS        0
#define STATS_ARP_REQUESTS      1
#define STATS_ARP_REPLIES_SENT  2
#define STATS_BROADCASTS        3
#define STATS_MULTICASTS        4
#define STATS_WHITELIST_BYPASSES 5
#define STATS_XSK_REDIRECTS     6
#define STATS_RINGBUF_EVENTS    7
#define STATS_RINGBUF_DROPS     8

static __always_inline void
emit_event(struct xdp_md *ctx, __u32 ifindex, __u16 event_type,
           struct ethhdr *eth, __be32 src_ip, __be32 dst_ip,
           __u8 ip_proto, __be16 sport, __be16 dport, __u16 vlan_id)
{
    struct hp_event *event;
    
    event = bpf_ringbuf_reserve(&hp_events, sizeof(*event), 0);
    if (!event) {
        update_stats(ifindex, STATS_RINGBUF_DROPS);
        return;
    }
    
    event->timestamp_ns = bpf_ktime_get_ns();
    event->ifindex = ifindex;
    event->event_type = event_type;
    event->vlan_id = vlan_id;
    
    __builtin_memcpy(event->src_mac, eth->h_source, 6);
    __builtin_memcpy(event->dst_mac, eth->h_dest, 6);
    event->eth_proto = bpf_ntohs(eth->h_proto);
    
    event->src_ip = src_ip;
    event->dst_ip = dst_ip;
    event->ip_proto = ip_proto;
    event->src_port = sport;
    event->dst_port = dport;
    event->pkt_len = (__u16)(ctx->data_end - ctx->data);
    
    bpf_ringbuf_submit(event, 0);
    update_stats(ifindex, STATS_RINGBUF_EVENTS);
}

static __always_inline void
generate_guard_mac(__be32 ip, __u8 *mac)
{
    mac[0] = 0x02;
    mac[1] = 0x00;
    mac[2] = (ip >> 0) & 0xff;
    mac[3] = (ip >> 8) & 0xff;
    mac[4] = (ip >> 16) & 0xff;
    mac[5] = (ip >> 24) & 0xff;
}

static __always_inline int
send_arp_reply(struct xdp_md *ctx, struct ethhdr *eth, void *data_end,
               __be32 guard_ip, __u32 ifindex)
{
    struct arphdr *arp = (void *)(eth + 1);
    if ((void *)(arp + 1) > data_end)
        return -1;
    
    __u8 *arp_sha = (__u8 *)(arp + 1);
    __be32 *arp_spa = (__be32 *)(arp_sha + 6);
    __u8 *arp_tha = (__u8 *)(arp_spa + 1);
    __be32 *arp_tpa = (__be32 *)(arp_tha + 6);
    
    if ((void *)(arp_tpa + 1) > data_end)
        return -1;
    
    __u8 guard_mac[6];
    __u8 *configured_mac = bpf_map_lookup_elem(&hp_guard_macs, &guard_ip);
    if (configured_mac) {
        __builtin_memcpy(guard_mac, configured_mac, 6);
    } else {
        generate_guard_mac(guard_ip, guard_mac);
    }
    
    __u8 tmp_mac[6];
    __be32 tmp_ip;
    
    __builtin_memcpy(tmp_mac, arp_sha, 6);
    tmp_ip = *arp_spa;
    
    __builtin_memcpy(arp_sha, guard_mac, 6);
    *arp_spa = *arp_tpa;
    __builtin_memcpy(arp_tha, tmp_mac, 6);
    *arp_tpa = tmp_ip;
    
    arp->ar_op = bpf_htons(ARPOP_REPLY);
    
    __builtin_memcpy(eth->h_dest, eth->h_source, 6);
    __builtin_memcpy(eth->h_source, guard_mac, 6);
    
    update_stats(ifindex, STATS_ARP_REPLIES_SENT);
    
    return XDP_TX;
}

static __always_inline int
process_arp(struct xdp_md *ctx, struct rs_ctx *rs_ctx, struct ethhdr *eth,
            void *data_end, __u32 ifindex, struct hp_if_config *if_cfg)
{
    struct arphdr *arp;
    __u8 *arp_sha;
    __be32 *arp_spa, *arp_tpa;
    struct hp_guard_entry *guard;
    
    arp = (void *)(eth + 1);
    if ((void *)(arp + 1) > data_end)
        return -1;
    
    if (arp->ar_hrd != bpf_htons(ARPHRD_ETHER) ||
        arp->ar_pro != bpf_htons(ETH_P_IP) ||
        arp->ar_hln != 6 || arp->ar_pln != 4)
        return -1;
    
    arp_sha = (__u8 *)(arp + 1);
    arp_spa = (__be32 *)(arp_sha + 6);
    arp_tpa = (__be32 *)((__u8 *)(arp_spa + 1) + 6);
    
    if ((void *)(arp_tpa + 1) > data_end)
        return -1;
    
    guard = lookup_guard(*arp_tpa);
    if (!guard)
        return -1;
    
    if (is_whitelisted(arp_sha)) {
        update_stats(ifindex, STATS_WHITELIST_BYPASSES);
        return -1;
    }
    
    update_stats(ifindex, STATS_GUARD_HITS);
    
    if (arp->ar_op == bpf_htons(ARPOP_REQUEST)) {
        update_stats(ifindex, STATS_ARP_REQUESTS);
        emit_event(ctx, ifindex, HP_EVENT_ARP_REQUEST, eth,
                   *arp_spa, *arp_tpa, 0, 0, 0, rs_ctx->ingress_vlan);
        
        if (if_cfg->flags & HP_IF_ARP_REPLY) {
            return send_arp_reply(ctx, eth, data_end, *arp_tpa, ifindex);
        }
    }
    
    return XDP_DROP;
}

static __always_inline int
process_ip(struct xdp_md *ctx, struct rs_ctx *rs_ctx, struct ethhdr *eth,
           void *data_end, __u32 ifindex, struct hp_if_config *if_cfg)
{
    struct iphdr *ip;
    struct hp_guard_entry *guard;
    __be16 sport = 0, dport = 0;
    
    ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return -1;
    
    if (ip->ihl < 5)
        return -1;
    
    guard = lookup_guard(ip->daddr);
    if (!guard)
        return -1;
    
    if (is_whitelisted(eth->h_source)) {
        update_stats(ifindex, STATS_WHITELIST_BYPASSES);
        return -1;
    }
    
    void *l4 = (void *)ip + (ip->ihl * 4);
    if (ip->protocol == IPPROTO_TCP && l4 + sizeof(struct tcphdr) <= data_end) {
        struct tcphdr *tcp = l4;
        sport = tcp->source;
        dport = tcp->dest;
    } else if (ip->protocol == IPPROTO_UDP && l4 + sizeof(struct udphdr) <= data_end) {
        struct udphdr *udp = l4;
        sport = udp->source;
        dport = udp->dest;
    }
    
    update_stats(ifindex, STATS_GUARD_HITS);
    emit_event(ctx, ifindex, HP_EVENT_GUARD_HIT, eth,
               ip->saddr, ip->daddr, ip->protocol, sport, dport,
               rs_ctx->ingress_vlan);
    
    return XDP_DROP;
}

static __always_inline void
process_bcast_mcast(struct xdp_md *ctx, struct rs_ctx *rs_ctx,
                    struct ethhdr *eth, void *data_end, __u32 ifindex,
                    struct hp_if_config *if_cfg, int is_bcast)
{
    __be32 src_ip = 0, dst_ip = 0;
    __u8 ip_proto = 0;
    __be16 sport = 0, dport = 0;
    __u16 event_type;
    
    if (is_bcast) {
        if (!(if_cfg->flags & HP_IF_CAPTURE_BCAST))
            return;
        update_stats(ifindex, STATS_BROADCASTS);
        event_type = HP_EVENT_BROADCAST;
    } else {
        if (!(if_cfg->flags & HP_IF_CAPTURE_MCAST))
            return;
        update_stats(ifindex, STATS_MULTICASTS);
        event_type = HP_EVENT_MULTICAST;
    }
    
    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) <= data_end && ip->ihl >= 5) {
            src_ip = ip->saddr;
            dst_ip = ip->daddr;
            ip_proto = ip->protocol;
            
            if (ip->protocol == IPPROTO_UDP) {
                struct udphdr *udp = (void *)ip + (ip->ihl * 4);
                if ((void *)(udp + 1) <= data_end) {
                    sport = udp->source;
                    dport = udp->dest;
                }
            }
        }
    } else if (eth->h_proto == bpf_htons(ETH_P_ARP)) {
        struct arphdr *arp = (void *)(eth + 1);
        if ((void *)(arp + 1) <= data_end &&
            arp->ar_hrd == bpf_htons(ARPHRD_ETHER) &&
            arp->ar_pro == bpf_htons(ETH_P_IP)) {
            __u8 *arp_sha = (__u8 *)(arp + 1);
            __be32 *arp_spa = (__be32 *)(arp_sha + 6);
            __u8 *arp_tha = (__u8 *)(arp_spa + 1);
            __be32 *arp_tpa = (__be32 *)(arp_tha + 6);
            if ((void *)(arp_tpa + 1) <= data_end) {
                src_ip = *arp_spa;
                dst_ip = *arp_tpa;
            }
        }
    }
    
    emit_event(ctx, ifindex, event_type, eth, src_ip, dst_ip,
               ip_proto, sport, dport, rs_ctx->ingress_vlan);
}

SEC("xdp")
int honeypot_process(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth;
    struct rs_ctx *rs_ctx;
    struct hp_if_config *if_cfg;
    __u32 ifindex;
    int ret;
    
    rs_ctx = RS_GET_CTX();
    if (!rs_ctx)
        return XDP_PASS;
    
    if (rs_ctx->action == XDP_DROP)
        return XDP_DROP;
    
    eth = data;
    if ((void *)(eth + 1) > data_end)
        goto next_module;
    
    ifindex = ctx->ingress_ifindex;
    
    if_cfg = bpf_map_lookup_elem(&hp_if_configs, &ifindex);
    if (!if_cfg || !(if_cfg->flags & HP_IF_ENABLED))
        goto next_module;
    
    if (is_broadcast_mac(eth->h_dest)) {
        process_bcast_mcast(ctx, rs_ctx, eth, data_end, ifindex, if_cfg, 1);
        goto next_module;
    }
    
    if (is_multicast_mac(eth->h_dest)) {
        process_bcast_mcast(ctx, rs_ctx, eth, data_end, ifindex, if_cfg, 0);
        goto next_module;
    }
    
    switch (bpf_ntohs(eth->h_proto)) {
    case ETH_P_ARP:
        ret = process_arp(ctx, rs_ctx, eth, data_end, ifindex, if_cfg);
        if (ret >= 0)
            return ret;
        break;
        
    case ETH_P_IP:
        ret = process_ip(ctx, rs_ctx, eth, data_end, ifindex, if_cfg);
        if (ret >= 0)
            return ret;
        break;
        
    default:
        break;
    }
    
next_module:
    RS_TAIL_CALL_NEXT(ctx, rs_ctx);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
