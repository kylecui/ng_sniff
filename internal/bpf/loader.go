package bpf

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -I/usr/include -I/usr/include/x86_64-linux-gnu" honeypot ../../bpf/honeypot.bpf.c -- -I../../bpf

const (
	DefaultPinPath  = "/sys/fs/bpf"
	RswitchPinPath  = "/sys/fs/bpf"
	StandalonePinPath = "/sys/fs/bpf/ng_sniff"
)

type GuardType uint8

const (
	GuardTypeStatic  GuardType = 0
	GuardTypeDynamic GuardType = 1
)

type GuardEntry struct {
	GuardType GuardType
	Flags     uint8
	VlanID    uint16
	Ifindex   uint32
}

type WhitelistKey struct {
	MAC [6]byte
	_   uint16
}

type WhitelistEntry struct {
	MAC   [6]byte
	Flags uint8
	_     uint8
}

type IfConfig struct {
	Flags      uint32
	XskQueueID uint32
}

const (
	IfFlagEnabled      uint32 = 1 << 0
	IfFlagCaptureBcast uint32 = 1 << 1
	IfFlagCaptureMcast uint32 = 1 << 2
	IfFlagARPReply     uint32 = 1 << 3
)

type Stats struct {
	GuardHits         uint64
	ARPRequests       uint64
	ARPRepliesSent    uint64
	Broadcasts        uint64
	Multicasts        uint64
	WhitelistBypasses uint64
	XskRedirects      uint64
	RingbufEvents     uint64
	RingbufDrops      uint64
}

type Loader struct {
	objs          *honeypotObjects
	staticGuards  *ebpf.Map
	dynamicGuards *ebpf.Map
	guardMacs     *ebpf.Map
	whitelist     *ebpf.Map
	ifConfigs     *ebpf.Map
	xsksMap       *ebpf.Map
	events        *ebpf.Map
	statsMap      *ebpf.Map
	pinPath       string
	standalone    bool
}

func NewLoader() *Loader {
	return &Loader{
		pinPath:    RswitchPinPath,
		standalone: false,
	}
}

func NewStandaloneLoader() *Loader {
	return &Loader{
		pinPath:    StandalonePinPath,
		standalone: true,
	}
}

func (l *Loader) Load() error {
	if l.standalone {
		return l.loadStandalone()
	}
	return l.loadFromPinned()
}

func (l *Loader) loadFromPinned() error {
	var err error

	l.staticGuards, err = ebpf.LoadPinnedMap(filepath.Join(l.pinPath, "hp_static_guards"), nil)
	if err != nil {
		return fmt.Errorf("load hp_static_guards: %w", err)
	}

	l.dynamicGuards, err = ebpf.LoadPinnedMap(filepath.Join(l.pinPath, "hp_dynamic_guards"), nil)
	if err != nil {
		return fmt.Errorf("load hp_dynamic_guards: %w", err)
	}

	l.guardMacs, err = ebpf.LoadPinnedMap(filepath.Join(l.pinPath, "hp_guard_macs"), nil)
	if err != nil {
		return fmt.Errorf("load hp_guard_macs: %w", err)
	}

	l.whitelist, err = ebpf.LoadPinnedMap(filepath.Join(l.pinPath, "hp_whitelist"), nil)
	if err != nil {
		return fmt.Errorf("load hp_whitelist: %w", err)
	}

	l.ifConfigs, err = ebpf.LoadPinnedMap(filepath.Join(l.pinPath, "hp_if_configs"), nil)
	if err != nil {
		return fmt.Errorf("load hp_if_configs: %w", err)
	}

	l.xsksMap, err = ebpf.LoadPinnedMap(filepath.Join(l.pinPath, "hp_xsks_map"), nil)
	if err != nil {
		return fmt.Errorf("load hp_xsks_map: %w", err)
	}

	l.events, err = ebpf.LoadPinnedMap(filepath.Join(l.pinPath, "hp_events"), nil)
	if err != nil {
		return fmt.Errorf("load hp_events: %w", err)
	}

	l.statsMap, err = ebpf.LoadPinnedMap(filepath.Join(l.pinPath, "hp_stats_map"), nil)
	if err != nil {
		return fmt.Errorf("load hp_stats_map: %w", err)
	}

	return nil
}

func (l *Loader) loadStandalone() error {
	if err := os.MkdirAll(l.pinPath, 0755); err != nil {
		return fmt.Errorf("create pin path: %w", err)
	}

	opts := &ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{
			PinPath: l.pinPath,
		},
	}

	objs := &honeypotObjects{}
	if err := loadHoneypotObjects(objs, opts); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}

	l.objs = objs
	l.staticGuards = objs.HpStaticGuards
	l.dynamicGuards = objs.HpDynamicGuards
	l.guardMacs = objs.HpGuardMacs
	l.whitelist = objs.HpWhitelist
	l.ifConfigs = objs.HpIfConfigs
	l.xsksMap = objs.HpXsksMap
	l.events = objs.HpEvents
	l.statsMap = objs.HpStatsMap

	return nil
}

func (l *Loader) Close() error {
	if l.standalone && l.objs != nil {
		return l.objs.Close()
	}

	var errs []error
	if l.staticGuards != nil {
		errs = append(errs, l.staticGuards.Close())
	}
	if l.dynamicGuards != nil {
		errs = append(errs, l.dynamicGuards.Close())
	}
	if l.guardMacs != nil {
		errs = append(errs, l.guardMacs.Close())
	}
	if l.whitelist != nil {
		errs = append(errs, l.whitelist.Close())
	}
	if l.ifConfigs != nil {
		errs = append(errs, l.ifConfigs.Close())
	}
	if l.xsksMap != nil {
		errs = append(errs, l.xsksMap.Close())
	}
	if l.events != nil {
		errs = append(errs, l.events.Close())
	}
	if l.statsMap != nil {
		errs = append(errs, l.statsMap.Close())
	}

	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func (l *Loader) Program() *ebpf.Program {
	if l.objs == nil {
		return nil
	}
	return l.objs.HoneypotProcess
}

func (l *Loader) XsksMap() *ebpf.Map {
	return l.xsksMap
}

func (l *Loader) EventsMap() *ebpf.Map {
	return l.events
}

func (l *Loader) AddStaticGuard(ip net.IP, vlanID uint16, ifindex uint32) error {
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("not an IPv4 address: %v", ip)
	}

	key := binary.BigEndian.Uint32(ip4)
	entry := GuardEntry{
		GuardType: GuardTypeStatic,
		VlanID:    vlanID,
		Ifindex:   ifindex,
	}

	return l.staticGuards.Put(key, entry)
}

func (l *Loader) AddStaticGuardWithMAC(ip net.IP, vlanID uint16, ifindex uint32, mac net.HardwareAddr) error {
	if err := l.AddStaticGuard(ip, vlanID, ifindex); err != nil {
		return err
	}

	if mac != nil && len(mac) == 6 {
		ip4 := ip.To4()
		key := binary.BigEndian.Uint32(ip4)
		var macBytes [6]byte
		copy(macBytes[:], mac)
		return l.guardMacs.Put(key, macBytes)
	}

	return nil
}

func (l *Loader) RemoveStaticGuard(ip net.IP) error {
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("not an IPv4 address: %v", ip)
	}

	key := binary.BigEndian.Uint32(ip4)
	return l.staticGuards.Delete(key)
}

func (l *Loader) AddDynamicGuard(ip net.IP, vlanID uint16, ifindex uint32) error {
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("not an IPv4 address: %v", ip)
	}

	key := binary.BigEndian.Uint32(ip4)
	entry := GuardEntry{
		GuardType: GuardTypeDynamic,
		VlanID:    vlanID,
		Ifindex:   ifindex,
	}

	return l.dynamicGuards.Put(key, entry)
}

func (l *Loader) AddWhitelist(mac net.HardwareAddr) error {
	if len(mac) != 6 {
		return fmt.Errorf("invalid MAC address length: %d", len(mac))
	}

	key := WhitelistKey{}
	copy(key.MAC[:], mac)

	entry := WhitelistEntry{Flags: 0x01}
	copy(entry.MAC[:], mac)

	return l.whitelist.Put(key, entry)
}

func (l *Loader) RemoveWhitelist(mac net.HardwareAddr) error {
	if len(mac) != 6 {
		return fmt.Errorf("invalid MAC address length: %d", len(mac))
	}

	key := WhitelistKey{}
	copy(key.MAC[:], mac)

	return l.whitelist.Delete(key)
}

func (l *Loader) ConfigureInterface(ifindex uint32, cfg IfConfig) error {
	return l.ifConfigs.Put(ifindex, cfg)
}

func (l *Loader) GetStats(ifindex uint32) (*Stats, error) {
	var stats Stats
	if err := l.statsMap.Lookup(ifindex, &stats); err != nil {
		return nil, err
	}
	return &stats, nil
}

func (l *Loader) Unpin() error {
	if !l.standalone {
		return nil
	}

	entries, err := os.ReadDir(l.pinPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	for _, entry := range entries {
		path := filepath.Join(l.pinPath, entry.Name())
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}

	return os.Remove(l.pinPath)
}
