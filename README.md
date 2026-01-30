# ng_sniff

Next-generation honeypot system built on the rswitch eBPF/XDP framework. Migrated from the jzzn project with modern architecture.

## Overview

ng_sniff creates virtual "guard" IP addresses on network interfaces to detect reconnaissance and attack attempts. When traffic targets a guard IP, it's captured and analyzed to identify potential threats.

### Key Features

- **XDP-accelerated packet processing** - Runs at stage 35 of rswitch XDP pipeline for wire-speed performance
- **In-kernel ARP reply** - Generates ARP responses directly in BPF (XDP_TX) without userspace involvement
- **AF_XDP for complex handling** - Redirects guard IP hits to userspace via AF_XDP for logging and advanced processing
- **Ringbuf for metadata** - Captures broadcast/multicast events with minimal overhead
- **Flexible storage** - PostgreSQL and syslog backends for attack logging
- **Cloud-ready** - gRPC agent support for centralized configuration (planned)

## Architecture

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

| Traffic Type | Detection | Delivery Method | Action |
|--------------|-----------|-----------------|--------|
| Guard IP hit (ARP) | dst_ip in guard_map | AF_XDP | Log attack, generate ARP reply |
| Guard IP hit (IP) | dst_ip in guard_map | AF_XDP | Log attack, optionally forward to honeypot |
| Broadcast | dst_mac = ff:ff:ff:ff:ff:ff | Ringbuf | Metadata logging only |
| Multicast | dst_mac[0] & 0x01 | Ringbuf | Metadata logging only |
| Normal | None of the above | XDP_PASS | Passthrough to kernel stack |

## Project Structure

```
ng_sniff/
├── cmd/
│   └── honeypotd/          # Main daemon entry point
│       └── main.go
├── internal/
│   ├── bpf/                # BPF map management (cilium/ebpf)
│   │   ├── loader.go       # Map loading and manipulation
│   │   ├── ringbuf.go      # Ringbuf consumer
│   │   └── honeypot_bpf*.go # Generated bpf2go code
│   ├── afxdp/              # AF_XDP packet processing
│   │   └── processor.go    # Packet parsing and handling
│   ├── storage/            # Storage backends
│   │   ├── storage.go      # Interface definitions
│   │   ├── postgresql.go   # PostgreSQL backend
│   │   └── syslog.go       # Syslog backend
│   └── config/             # Configuration loading
│       └── config.go
├── bpf/                    # BPF source code
│   ├── honeypot.bpf.c      # Main XDP program
│   ├── honeypot_maps.h     # Map definitions
│   ├── rswitch_compat.h    # rswitch framework compatibility
│   └── vmlinux.h           # Kernel type definitions
├── configs/
│   └── config.yaml         # Example configuration
├── bin/                    # Compiled binaries
│   └── honeypotd
├── Makefile
├── go.mod
└── go.sum
```

## Requirements

- Linux kernel 5.10+ (for BPF features)
- Go 1.22+
- clang/llvm (for BPF compilation)
- bpftool (for vmlinux.h generation)
- rswitch framework (for XDP pipeline integration)

## Build

```bash
# Generate vmlinux.h (one-time, requires root)
make vmlinux

# Build BPF program and Go daemon
make all

# Clean build artifacts
make clean
```

## Configuration

Create `/etc/honeypotd/config.yaml`:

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
  - mac: "00:11:22:33:44:55"  # Gateway - ignore traffic from this MAC

storage:
  postgresql:
    enabled: false
    dsn: "postgres://user:pass@localhost/honeypot"
  syslog:
    enabled: false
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

## Usage

```bash
# Run with default config
sudo ./bin/honeypotd

# Run with custom config
sudo ./bin/honeypotd -config /path/to/config.yaml
```

## Development Status

### Completed

- [x] BPF program structure with rswitch integration
- [x] Guard IP map management (static/dynamic)
- [x] In-kernel ARP reply generation
- [x] Ringbuf event emission for broadcast/multicast
- [x] Go daemon with BPF map loading
- [x] Ringbuf consumer for events
- [x] AF_XDP processor skeleton
- [x] PostgreSQL storage backend
- [x] Syslog storage backend
- [x] Configuration loading

### In Progress

- [ ] AF_XDP socket implementation (gvisor/xdp integration)
- [ ] Actual packet processing in AF_XDP path

### Planned

- [ ] DHCP snooping for dynamic guard population
- [ ] Honeypot forwarding (Cowrie, Dionaea, Conpot)
- [ ] Cloud sync via gRPC
- [ ] IPv6 support
- [ ] Web UI for monitoring
- [ ] Prometheus metrics export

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

## License

GPL-2.0-or-later (BPF code)
