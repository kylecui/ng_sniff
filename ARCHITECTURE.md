# ng_sniff Architecture

Next-generation honeypot system migrated from jzzn, built on the rswitch eBPF/XDP framework.

## Overview

ng_sniff creates virtual "guard" IP addresses on network interfaces to detect reconnaissance and attack attempts. When traffic targets a guard IP, it's captured and analyzed to identify potential threats.

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Network Interface                            │
└─────────────────────────────────────────────────────────────────────┘
                                   │
                                   ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      rswitch XDP Pipeline                            │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐            │
│  │dispatcher│─▶│  vlan    │─▶│ honeypot │─▶│ lastcall │            │
│  │ (stage 0)│  │(stage 20)│  │(stage 35)│  │(stage 90)│            │
│  └──────────┘  └──────────┘  └────┬─────┘  └──────────┘            │
└───────────────────────────────────┼─────────────────────────────────┘
                                    │
                    ┌───────────────┼───────────────┐
                    │               │               │
                    ▼               ▼               ▼
             ┌──────────┐    ┌──────────┐    ┌──────────┐
             │ AF_XDP   │    │ Ringbuf  │    │ XDP_PASS │
             │(guard hit)│   │(bcast/mc)│    │ (normal) │
             └────┬─────┘    └────┬─────┘    └──────────┘
                  │               │
                  ▼               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                        honeypotd (Go)                                │
│  ┌────────────────┐  ┌────────────────┐  ┌────────────────┐        │
│  │ AF_XDP Processor│  │Ringbuf Consumer│  │  Cloud Agent  │        │
│  │  - Parse packet │  │  - Metadata    │  │  - gRPC sync  │        │
│  │  - ARP reply    │  │  - Statistics  │  │  - Config push│        │
│  │  - Attack log   │  │                │  │               │        │
│  └───────┬────────┘  └───────┬────────┘  └───────┬────────┘        │
│          │                   │                   │                  │
│          └───────────────────┼───────────────────┘                  │
│                              ▼                                      │
│                    ┌────────────────┐                               │
│                    │    Storage     │                               │
│                    │  - PostgreSQL  │                               │
│                    │  - Syslog      │                               │
│                    └────────────────┘                               │
└─────────────────────────────────────────────────────────────────────┘
```

## Traffic Classification

| Traffic Type | Detection | Delivery Method | Userspace Action |
|--------------|-----------|-----------------|------------------|
| Guard IP hit (ARP) | dst_ip in guard_map | AF_XDP | Parse, log attack, generate ARP reply |
| Guard IP hit (IP) | dst_ip in guard_map | AF_XDP | Parse, log attack, optionally forward to honeypot |
| Broadcast | dst_mac = ff:ff:ff:ff:ff:ff | Ringbuf | Metadata logging only |
| Multicast | dst_mac[0] & 0x01 | Ringbuf | Metadata logging only |
| Normal | None of the above | XDP_PASS | Passthrough to kernel stack |

## Components

### BPF Module (`bpf/honeypot.bpf.c`)

Runs in XDP context at stage 35 of rswitch pipeline.

**Maps:**
- `hp_static_guards` - Statically configured guard IPs (from config)
- `hp_dynamic_guards` - Dynamically learned guard IPs (future: DHCP snooping)
- `hp_whitelist` - MAC addresses to ignore (trusted devices)
- `hp_events` - Ringbuf for broadcast/multicast metadata
- `hp_xsks_map` - XSKMAP for AF_XDP socket binding
- `hp_if_configs` - Per-interface honeypot configuration
- `hp_stats_map` - Per-CPU statistics counters

**Processing Flow:**
1. Get rswitch context (`RS_GET_CTX`)
2. Check per-interface config (`hp_if_configs`)
3. Detect broadcast/multicast → emit to ringbuf
4. For ARP: check if target IP is guard → redirect to AF_XDP
5. For IP: check if dest IP is guard → redirect to AF_XDP
6. Otherwise: `RS_TAIL_CALL_NEXT` to continue pipeline

### Go Daemon (`cmd/honeypotd`)

Userspace daemon managing the honeypot system.

**Packages:**
- `internal/bpf` - BPF map management via cilium/ebpf
- `internal/afxdp` - AF_XDP packet processing via gvisor/xdp
- `internal/storage` - PostgreSQL and syslog backends
- `internal/cloud` - gRPC agent for cloud config sync
- `internal/honeypot` - Advanced honeypot routing (Cowrie, Dionaea)

## Data Structures

### Guard Entry
```go
type GuardEntry struct {
    GuardType uint8  // 0=static, 1=dynamic
    Flags     uint8
    VlanID    uint16
    Ifindex   uint32
}
```

### Event (Ringbuf)
```go
type Event struct {
    TimestampNs uint64
    Ifindex     uint32
    EventType   uint16
    VlanID      uint16
    SrcMAC      [6]byte
    DstMAC      [6]byte
    EthProto    uint16
    SrcIP       uint32
    DstIP       uint32
    IPProto     uint8
    SrcPort     uint16
    DstPort     uint16
    PktLen      uint16
}
```

### Attack Log (matches jzzn format)
```go
type AttackLog struct {
    Timestamp   time.Time
    Ifindex     uint32
    VlanID      uint16
    AttackType  string  // "ARP_REQUEST", "TCP_SYN", "UDP", "ICMP", etc.
    SrcMAC      net.HardwareAddr
    DstMAC      net.HardwareAddr
    SrcIP       net.IP
    DstIP       net.IP
    SrcPort     uint16
    DstPort     uint16
    GuardType   string  // "static" or "dynamic"
}
```

## Configuration

```yaml
interfaces:
  - name: eth0
    enabled: true
    capture_broadcast: true
    capture_multicast: false
    arp_reply: true
    xsk_queue: 0

guards:
  static:
    - ip: 192.168.1.200
      vlan: 0
    - ip: 192.168.1.201
      vlan: 100

whitelist:
  - mac: "00:11:22:33:44:55"  # Gateway

storage:
  postgresql:
    dsn: "postgres://user:pass@localhost/honeypot"
  syslog:
    address: "192.168.1.10:514"
    facility: local0

cloud:
  enabled: false
  endpoint: "grpc.example.com:443"
  mtls:
    cert: /etc/honeypotd/client.crt
    key: /etc/honeypotd/client.key
    ca: /etc/honeypotd/ca.crt
```

## Migration from jzzn

| jzzn Component | ng_sniff Equivalent |
|----------------|---------------------|
| `sal_pcap.c` (libpcap) | AF_XDP via gvisor/xdp |
| `devNetCard::GetAction()` | BPF guard map lookup |
| `devNetCard::_capDevProcessArpTask()` | `process_arp()` in BPF + Go ARP handler |
| `devNetCard::_capDevProcessIpTask()` | `process_ip()` in BPF + Go packet handler |
| `devBase::CreateAttackSQL()` | `internal/storage` PostgreSQL writer |
| `STATICGUARDSET` | `hp_static_guards` map |
| `DYNAMICGUARDSET` | `hp_dynamic_guards` map |
| `WHITEDEVSET` | `hp_whitelist` map |

## Build

```bash
# Generate vmlinux.h (one-time)
make vmlinux

# Build BPF and Go
make all

# Run
sudo ./bin/honeypotd -config /etc/honeypotd/config.yaml
```

## Future Extensions

1. **DHCP Snooping** - Populate `hp_dynamic_guards` from DHCP traffic
2. **Honeypot Forwarding** - Route suspicious traffic to Cowrie/Dionaea/Conpot
3. **Cloud Sync** - gRPC streaming for centralized guard management
4. **IPv6 Support** - Extend guard maps and processing for IPv6
