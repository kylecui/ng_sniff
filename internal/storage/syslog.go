package storage

import (
	"context"
	"fmt"
	"log/syslog"
	"strings"
)

type Syslog struct {
	writer *syslog.Writer
}

var facilityMap = map[string]syslog.Priority{
	"local0": syslog.LOG_LOCAL0,
	"local1": syslog.LOG_LOCAL1,
	"local2": syslog.LOG_LOCAL2,
	"local3": syslog.LOG_LOCAL3,
	"local4": syslog.LOG_LOCAL4,
	"local5": syslog.LOG_LOCAL5,
	"local6": syslog.LOG_LOCAL6,
	"local7": syslog.LOG_LOCAL7,
}

func NewSyslog(address, facility string) (*Syslog, error) {
	fac, ok := facilityMap[strings.ToLower(facility)]
	if !ok {
		fac = syslog.LOG_LOCAL0
	}

	network := "udp"
	if strings.HasPrefix(address, "/") {
		network = "unix"
	}

	writer, err := syslog.Dial(network, address, fac|syslog.LOG_WARNING, "honeypotd")
	if err != nil {
		return nil, fmt.Errorf("connect to syslog: %w", err)
	}

	return &Syslog{writer: writer}, nil
}

func (s *Syslog) Store(ctx context.Context, log *AttackLog) error {
	msg := fmt.Sprintf(
		"HONEYPOT: type=%s src_mac=%s dst_mac=%s src_ip=%s dst_ip=%s src_port=%d dst_port=%d guard=%s vlan=%d iface=%s",
		log.AttackType,
		log.SrcMAC,
		log.DstMAC,
		log.SrcIP,
		log.DstIP,
		log.SrcPort,
		log.DstPort,
		log.GuardType,
		log.VlanID,
		log.InterfaceName,
	)

	return s.writer.Warning(msg)
}

func (s *Syslog) Close() error {
	return s.writer.Close()
}
