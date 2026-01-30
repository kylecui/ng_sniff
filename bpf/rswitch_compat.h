/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * rswitch_compat.h - Minimal rswitch framework compatibility layer
 *
 * This header provides the essential macros and structures needed to build
 * honeypot.bpf.c as a standalone module. In production, replace this with
 * the actual rswitch headers from your rswitch installation.
 *
 * To use with real rswitch:
 *   1. Clone rswitch: git clone https://github.com/kylecui/rswitch
 *   2. Replace this include with: #include "path/to/rswitch/bpf/core/uapi.h"
 */

#ifndef __RSWITCH_COMPAT_H__
#define __RSWITCH_COMPAT_H__

#include <bpf/bpf_helpers.h>

#define RS_ABI_VERSION          1
#define RS_MAX_PROGS            256
#define RS_MAX_INTERFACES       64
#define RS_VLAN_MAX_DEPTH       2
#define RS_ONLYKEY              0

#define RS_HOOK_XDP_INGRESS     0
#define RS_HOOK_XDP_EGRESS      1

#define RS_FLAG_MAY_DROP        (1 << 0)
#define RS_FLAG_MAY_REDIRECT    (1 << 1)
#define RS_FLAG_CREATES_EVENTS  (1 << 2)
#define RS_FLAG_MODIFIES_PKT    (1 << 3)

struct rs_module_desc {
    __u32 abi_version;
    __u32 hook;
    __u32 stage;
    __u32 flags;
    char  name[32];
    char  description[128];
};

#define RS_DECLARE_MODULE(_name, _hook, _stage, _flags, _desc) \
    const volatile struct rs_module_desc __rs_module \
    __attribute__((section(".rodata.mod"), used)) = { \
        .abi_version = RS_ABI_VERSION, \
        .hook = _hook, \
        .stage = _stage, \
        .flags = _flags, \
        .name = _name, \
        .description = _desc, \
    }

struct rs_layers {
    __u16 eth_proto;
    __u16 vlan_ids[RS_VLAN_MAX_DEPTH];
    __u8  vlan_depth;
    __u8  ip_proto;
    __u8  pad[2];
    __be32 saddr;
    __be32 daddr;
    __be16 sport;
    __be16 dport;
    __u16 l2_offset;
    __u16 l3_offset;
    __u16 l4_offset;
    __u16 payload_offset;
    __u32 payload_len;
};

struct rs_ctx {
    __u32 ifindex;
    __u32 timestamp;
    __u8  parsed;
    __u8  modified;
    __u8  pad[2];
    struct rs_layers layers;
    __u16 ingress_vlan;
    __u16 egress_vlan;
    __u8  prio;
    __u8  dscp;
    __u8  ecn;
    __u8  traffic_class;
    __u32 egress_ifindex;
    __u8  action;
    __u8  mirror;
    __u16 mirror_port;
    __u32 error;
    __u32 drop_reason;
    __u32 next_prog_id;
    __u32 call_depth;
    __u32 reserved[4];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct rs_ctx);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rs_ctx_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, RS_MAX_PROGS);
    __type(key, __u32);
    __type(value, __u32);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} rs_progs SEC(".maps");

#define RS_GET_CTX() ({ \
    __u32 __key = RS_ONLYKEY; \
    bpf_map_lookup_elem(&rs_ctx_map, &__key); \
})

#define RS_TAIL_CALL_NEXT(xdp_ctx_ptr, rs_ctx_ptr) ({ \
    if ((rs_ctx_ptr)->call_depth < 32) { \
        (rs_ctx_ptr)->call_depth++; \
        (rs_ctx_ptr)->next_prog_id++; \
        bpf_tail_call((xdp_ctx_ptr), &rs_progs, (rs_ctx_ptr)->next_prog_id); \
    } \
})

#endif /* __RSWITCH_COMPAT_H__ */
