package storage

import (
	"context"
	"fmt"
	"net"
	"time"
)

type AttackType string

const (
	AttackTypeARPRequest AttackType = "ARP_REQUEST"
	AttackTypeARPReply   AttackType = "ARP_REPLY"
	AttackTypeTCPSYN     AttackType = "TCP_SYN"
	AttackTypeTCP        AttackType = "TCP"
	AttackTypeUDP        AttackType = "UDP"
	AttackTypeICMP       AttackType = "ICMP"
	AttackTypeOther      AttackType = "OTHER"
)

type GuardType string

const (
	GuardTypeStatic  GuardType = "static"
	GuardTypeDynamic GuardType = "dynamic"
)

type AttackLog struct {
	ID          int64
	Timestamp   time.Time
	Ifindex     uint32
	InterfaceName string
	VlanID      uint16
	AttackType  AttackType
	SrcMAC      net.HardwareAddr
	DstMAC      net.HardwareAddr
	SrcIP       net.IP
	DstIP       net.IP
	SrcPort     uint16
	DstPort     uint16
	GuardType   GuardType
	PktLen      uint16
}

type Storage interface {
	Store(ctx context.Context, log *AttackLog) error
	Close() error
}

type MultiStorage struct {
	backends []Storage
}

func NewMultiStorage(backends ...Storage) *MultiStorage {
	return &MultiStorage{backends: backends}
}

func (m *MultiStorage) Store(ctx context.Context, log *AttackLog) error {
	var errs []error
	for _, backend := range m.backends {
		if err := backend.Store(ctx, log); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("storage errors: %v", errs)
	}
	return nil
}

func (m *MultiStorage) Close() error {
	var errs []error
	for _, backend := range m.backends {
		if err := backend.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("close errors: %v", errs)
	}
	return nil
}

func DetermineAttackType(ipProto uint8, srcPort, dstPort uint16, tcpFlags uint8) AttackType {
	switch ipProto {
	case 6:
		if tcpFlags&0x02 != 0 {
			return AttackTypeTCPSYN
		}
		return AttackTypeTCP
	case 17:
		return AttackTypeUDP
	case 1:
		return AttackTypeICMP
	default:
		return AttackTypeOther
	}
}
