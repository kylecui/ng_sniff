package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os/signal"
	"syscall"
	"time"

	"github.com/kylecui/ng_sniff/internal/afxdp"
	"github.com/kylecui/ng_sniff/internal/bpf"
	"github.com/kylecui/ng_sniff/internal/config"
	"github.com/kylecui/ng_sniff/internal/storage"
)

func main() {
	configPath := flag.String("config", "/etc/honeypotd/config.yaml", "config file path")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	loader := bpf.NewLoader()
	if err := loader.Load(); err != nil {
		log.Fatalf("load BPF: %v", err)
	}
	defer loader.Close()

	if err := setupGuards(loader, cfg); err != nil {
		log.Fatalf("setup guards: %v", err)
	}

	if err := setupWhitelist(loader, cfg); err != nil {
		log.Fatalf("setup whitelist: %v", err)
	}

	if err := setupInterfaces(loader, cfg); err != nil {
		log.Fatalf("setup interfaces: %v", err)
	}

	store, err := setupStorage(ctx, cfg)
	if err != nil {
		log.Fatalf("setup storage: %v", err)
	}
	defer store.Close()

	eventHandler := func(event *bpf.Event) {
		logEvent(event, store, ctx)
	}

	consumer, err := bpf.NewRingbufConsumer(loader, eventHandler)
	if err != nil {
		log.Fatalf("create ringbuf consumer: %v", err)
	}
	defer consumer.Close()

	go func() {
		if err := consumer.Run(ctx); err != nil && ctx.Err() == nil {
			log.Printf("ringbuf consumer error: %v", err)
		}
	}()

	processors, err := setupAFXDP(loader, cfg, store, ctx)
	if err != nil {
		log.Printf("AF_XDP setup warning: %v", err)
	}

	for _, proc := range processors {
		p := proc
		go func() {
			if err := p.Run(ctx); err != nil && ctx.Err() == nil {
				log.Printf("AF_XDP processor error: %v", err)
			}
		}()
	}

	log.Printf("honeypotd started with %d guards, %d whitelisted MACs",
		len(cfg.Guards.Static)+len(cfg.Guards.Dynamic),
		len(cfg.Whitelist))

	<-ctx.Done()
	log.Println("honeypotd shutting down")
}

func setupGuards(loader *bpf.Loader, cfg *config.Config) error {
	for _, guard := range cfg.Guards.Static {
		ip := net.ParseIP(guard.IP)
		if ip == nil {
			continue
		}
		if err := loader.AddStaticGuard(ip, guard.VlanID, 0); err != nil {
			return fmt.Errorf("add static guard %s: %w", guard.IP, err)
		}
		log.Printf("added static guard: %s (vlan %d)", guard.IP, guard.VlanID)
	}
	return nil
}

func setupWhitelist(loader *bpf.Loader, cfg *config.Config) error {
	for _, entry := range cfg.Whitelist {
		mac, err := net.ParseMAC(entry.MAC)
		if err != nil {
			continue
		}
		if err := loader.AddWhitelist(mac); err != nil {
			return fmt.Errorf("add whitelist %s: %w", entry.MAC, err)
		}
		log.Printf("added whitelist: %s", entry.MAC)
	}
	return nil
}

func setupInterfaces(loader *bpf.Loader, cfg *config.Config) error {
	for _, ifcfg := range cfg.Interfaces {
		if !ifcfg.Enabled {
			continue
		}

		iface, err := net.InterfaceByName(ifcfg.Name)
		if err != nil {
			return fmt.Errorf("find interface %s: %w", ifcfg.Name, err)
		}

		var flags uint32
		flags |= bpf.IfFlagEnabled
		if ifcfg.CaptureBroadcast {
			flags |= bpf.IfFlagCaptureBcast
		}
		if ifcfg.CaptureMulticast {
			flags |= bpf.IfFlagCaptureMcast
		}
		if ifcfg.ARPReply {
			flags |= bpf.IfFlagARPReply
		}

		bpfCfg := bpf.IfConfig{
			Flags:      flags,
			XskQueueID: ifcfg.XskQueue,
		}

		if err := loader.ConfigureInterface(uint32(iface.Index), bpfCfg); err != nil {
			return fmt.Errorf("configure interface %s: %w", ifcfg.Name, err)
		}
		log.Printf("configured interface: %s (ifindex %d)", ifcfg.Name, iface.Index)
	}
	return nil
}

func setupStorage(ctx context.Context, cfg *config.Config) (storage.Storage, error) {
	var backends []storage.Storage

	if cfg.Storage.PostgreSQL.Enabled {
		pg, err := storage.NewPostgreSQL(ctx, cfg.Storage.PostgreSQL.DSN)
		if err != nil {
			return nil, fmt.Errorf("postgresql: %w", err)
		}
		backends = append(backends, pg)
		log.Println("postgresql storage enabled")
	}

	if cfg.Storage.Syslog.Enabled {
		sl, err := storage.NewSyslog(cfg.Storage.Syslog.Address, cfg.Storage.Syslog.Facility)
		if err != nil {
			return nil, fmt.Errorf("syslog: %w", err)
		}
		backends = append(backends, sl)
		log.Println("syslog storage enabled")
	}

	if len(backends) == 0 {
		return &nullStorage{}, nil
	}

	return storage.NewMultiStorage(backends...), nil
}

func setupAFXDP(loader *bpf.Loader, cfg *config.Config, store storage.Storage, ctx context.Context) ([]*afxdp.Processor, error) {
	var processors []*afxdp.Processor

	for _, ifcfg := range cfg.Interfaces {
		if !ifcfg.Enabled {
			continue
		}

		iface, err := net.InterfaceByName(ifcfg.Name)
		if err != nil {
			continue
		}

		handler := func(pkt *afxdp.ParsedPacket) []byte {
			handlePacket(pkt, ifcfg.Name, store, ctx)
			return nil
		}

		proc, err := afxdp.NewProcessor(
			loader.XsksMap(),
			uint32(iface.Index),
			ifcfg.XskQueue,
			handler,
		)
		if err != nil {
			log.Printf("AF_XDP processor for %s: %v", ifcfg.Name, err)
			continue
		}

		processors = append(processors, proc)
	}

	return processors, nil
}

func logEvent(event *bpf.Event, store storage.Storage, ctx context.Context) {
	ifaceName := fmt.Sprintf("if%d", event.Ifindex)
	if iface, err := net.InterfaceByIndex(int(event.Ifindex)); err == nil {
		ifaceName = iface.Name
	}

	attackLog := &storage.AttackLog{
		Timestamp:     time.Unix(0, int64(event.TimestampNs)),
		Ifindex:       event.Ifindex,
		InterfaceName: ifaceName,
		VlanID:        event.VlanID,
		AttackType:    storage.AttackType(event.EventType.String()),
		SrcMAC:        event.SrcMAC,
		DstMAC:        event.DstMAC,
		SrcIP:         event.SrcIP,
		DstIP:         event.DstIP,
		SrcPort:       event.SrcPort,
		DstPort:       event.DstPort,
		GuardType:     storage.GuardTypeStatic,
		PktLen:        event.PktLen,
	}

	if err := store.Store(ctx, attackLog); err != nil {
		log.Printf("store event: %v", err)
	}
}

func handlePacket(pkt *afxdp.ParsedPacket, ifaceName string, store storage.Storage, ctx context.Context) {
	var attackType storage.AttackType
	if pkt.IsARP {
		if pkt.ARPOp == afxdp.ARPOpRequest {
			attackType = storage.AttackTypeARPRequest
		} else {
			attackType = storage.AttackTypeARPReply
		}
	} else if pkt.IsIP {
		attackType = storage.DetermineAttackType(pkt.IPProto, pkt.SrcPort, pkt.DstPort, 0)
	}

	attackLog := &storage.AttackLog{
		Timestamp:     time.Now(),
		InterfaceName: ifaceName,
		AttackType:    attackType,
		SrcMAC:        pkt.EthSrc,
		DstMAC:        pkt.EthDst,
		SrcIP:         pkt.IPSrc,
		DstIP:         pkt.IPDst,
		SrcPort:       pkt.SrcPort,
		DstPort:       pkt.DstPort,
		GuardType:     storage.GuardTypeStatic,
		PktLen:        uint16(len(pkt.Raw)),
	}

	if pkt.IsARP {
		attackLog.SrcIP = pkt.ARPSpa
		attackLog.DstIP = pkt.ARPTpa
	}

	if err := store.Store(ctx, attackLog); err != nil {
		log.Printf("store packet: %v", err)
	}
}

type nullStorage struct{}

func (n *nullStorage) Store(ctx context.Context, attack *storage.AttackLog) error {
	log.Printf("ATTACK: %s %s -> %s (%s -> %s)",
		attack.AttackType, attack.SrcMAC, attack.DstMAC, attack.SrcIP, attack.DstIP)
	return nil
}

func (n *nullStorage) Close() error { return nil }
