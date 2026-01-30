/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * honeypot_maps.h - BPF map definitions for honeypot module
 *
 * Part of ng_sniff - Next-generation honeypot system
 * Integrates with rswitch XDP framework
 */

#ifndef __HONEYPOT_MAPS_H__
#define __HONEYPOT_MAPS_H__

#include <bpf/bpf_helpers.h>

/* ============================================================================
 * Constants
 * ============================================================================ */

#define HP_MAX_GUARDS           4096    /* Max guard IPs per map */
#define HP_MAX_WHITELIST        1024    /* Max whitelisted devices */
#define HP_RINGBUF_SIZE         (1 << 20)  /* 1MB ringbuf for events */
#define HP_MAX_XSKS             64      /* Max AF_XDP sockets */

/* Event types for ringbuf */
#define HP_EVENT_BROADCAST      1       /* Broadcast packet detected */
#define HP_EVENT_MULTICAST      2       /* Multicast packet detected */
#define HP_EVENT_GUARD_HIT      3       /* Guard IP accessed (also sent via AF_XDP) */
#define HP_EVENT_ARP_REQUEST    4       /* ARP request to guard */
#define HP_EVENT_ARP_REPLY      5       /* ARP reply from guard (spoofed) */

/* Guard types (matches jzzn STATICGUARDSET/DYNAMICGUARDSET) */
#define HP_GUARD_STATIC         0       /* Statically configured guard */
#define HP_GUARD_DYNAMIC        1       /* Dynamically learned guard */

/* ============================================================================
 * Data Structures
 * ============================================================================ */

/*
 * Guard IP entry - value in guard maps
 * Minimal metadata needed for BPF decision making
 */
struct hp_guard_entry {
    __u8  guard_type;           /* HP_GUARD_STATIC or HP_GUARD_DYNAMIC */
    __u8  flags;                /* Reserved for future use */
    __u16 vlan_id;              /* VLAN this guard belongs to (0 = untagged) */
    __u32 ifindex;              /* Interface index where guard is active */
} __attribute__((packed));

/*
 * Whitelist entry - MAC addresses that should never trigger alerts
 * Matches jzzn WHITEDEVSET concept
 */
struct hp_whitelist_entry {
    __u8  mac[6];               /* MAC address */
    __u8  flags;                /* 0x01 = active */
    __u8  _pad;
} __attribute__((packed));

/*
 * Whitelist key - lookup by MAC address
 */
struct hp_whitelist_key {
    __u8  mac[6];
    __u16 _pad;
} __attribute__((packed));

/*
 * Event metadata sent via ringbuf
 * For broadcast/multicast and auxiliary guard hit info
 */
struct hp_event {
    __u64 timestamp_ns;         /* bpf_ktime_get_ns() */
    __u32 ifindex;              /* Ingress interface */
    __u16 event_type;           /* HP_EVENT_* */
    __u16 vlan_id;              /* VLAN ID (0 = untagged) */
    
    /* L2 info */
    __u8  src_mac[6];
    __u8  dst_mac[6];
    __u16 eth_proto;            /* ETH_P_ARP, ETH_P_IP, etc. */
    __u16 _pad1;
    
    /* L3 info (if applicable) */
    __be32 src_ip;
    __be32 dst_ip;
    
    /* L4 info (if applicable) */
    __u8  ip_proto;             /* IPPROTO_TCP, IPPROTO_UDP, etc. */
    __u8  _pad2;
    __be16 src_port;
    __be16 dst_port;
    __u16 pkt_len;              /* Total packet length */
} __attribute__((packed));

/*
 * Per-interface honeypot configuration
 */
struct hp_if_config {
    __u32 flags;                /* Enabled features bitmask */
    __u32 xsk_queue_id;         /* AF_XDP queue to redirect to */
} __attribute__((packed));

/* hp_if_config.flags bits */
#define HP_IF_ENABLED           (1 << 0)    /* Honeypot active on this interface */
#define HP_IF_CAPTURE_BCAST     (1 << 1)    /* Capture broadcast to ringbuf */
#define HP_IF_CAPTURE_MCAST     (1 << 2)    /* Capture multicast to ringbuf */
#define HP_IF_ARP_REPLY         (1 << 3)    /* Generate ARP replies for guards */

/* ============================================================================
 * BPF Maps
 * ============================================================================ */

/*
 * Static guard map - configured guard IPs
 * Key: IPv4 address (network byte order)
 * Value: hp_guard_entry
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HP_MAX_GUARDS);
    __type(key, __be32);
    __type(value, struct hp_guard_entry);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} hp_static_guards SEC(".maps");

/*
 * Dynamic guard map - learned guard IPs (from DHCP snooping, etc.)
 * Key: IPv4 address (network byte order)
 * Value: hp_guard_entry
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HP_MAX_GUARDS);
    __type(key, __be32);
    __type(value, struct hp_guard_entry);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} hp_dynamic_guards SEC(".maps");

/*
 * Whitelist map - MAC addresses to ignore
 * Key: hp_whitelist_key (MAC address)
 * Value: hp_whitelist_entry
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, HP_MAX_WHITELIST);
    __type(key, struct hp_whitelist_key);
    __type(value, struct hp_whitelist_entry);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} hp_whitelist SEC(".maps");

/*
 * Event ringbuf - for broadcast/multicast metadata
 * Consumed by Go userspace daemon
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, HP_RINGBUF_SIZE);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} hp_events SEC(".maps");

/*
 * AF_XDP socket map - for redirecting guard hit packets
 * Key: queue index
 * Value: XDP socket fd (populated by userspace)
 */
struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, HP_MAX_XSKS);
    __type(key, __u32);
    __type(value, __u32);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} hp_xsks_map SEC(".maps");

/*
 * Per-interface configuration
 * Key: ifindex
 * Value: hp_if_config
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, struct hp_if_config);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} hp_if_configs SEC(".maps");

/*
 * Statistics per interface
 * Key: ifindex
 * Value: hp_stats
 */
struct hp_stats {
    __u64 guard_hits;           /* Total guard IP hits */
    __u64 arp_requests;         /* ARP requests to guards */
    __u64 arp_replies_sent;     /* ARP replies generated */
    __u64 broadcasts;           /* Broadcast packets seen */
    __u64 multicasts;           /* Multicast packets seen */
    __u64 whitelist_bypasses;   /* Packets from whitelisted MACs */
    __u64 xsk_redirects;        /* Packets sent to AF_XDP */
    __u64 ringbuf_events;       /* Events sent to ringbuf */
    __u64 ringbuf_drops;        /* Events dropped (ringbuf full) */
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, struct hp_stats);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} hp_stats_map SEC(".maps");

#endif /* __HONEYPOT_MAPS_H__ */
