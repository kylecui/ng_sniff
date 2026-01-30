package afxdp

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"

	"github.com/cilium/ebpf"
)

const (
	EthTypeARP = 0x0806
	EthTypeIP  = 0x0800

	ARPOpRequest = 1
	ARPOpReply   = 2

	IPProtoTCP  = 6
	IPProtoUDP  = 17
	IPProtoICMP = 1
)

type Packet struct {
	Ifindex   uint32
	Data      []byte
	Timestamp uint64
}

type ParsedPacket struct {
	Raw       []byte
	Ifindex   uint32
	Timestamp uint64

	EthSrc   net.HardwareAddr
	EthDst   net.HardwareAddr
	EthProto uint16

	IsARP    bool
	ARPOp    uint16
	ARPSha   net.HardwareAddr
	ARPSpa   net.IP
	ARPTha   net.HardwareAddr
	ARPTpa   net.IP

	IsIP     bool
	IPSrc    net.IP
	IPDst    net.IP
	IPProto  uint8
	SrcPort  uint16
	DstPort  uint16
}

type PacketHandler func(pkt *ParsedPacket) []byte

type Processor struct {
	xsksMap     *ebpf.Map
	handler     PacketHandler
	ifindex     uint32
	queueID     uint32
	mac         net.HardwareAddr
	mu          sync.RWMutex
	guardMACs   map[uint32]net.HardwareAddr
}

func NewProcessor(xsksMap *ebpf.Map, ifindex uint32, queueID uint32, handler PacketHandler) (*Processor, error) {
	iface, err := net.InterfaceByIndex(int(ifindex))
	if err != nil {
		return nil, fmt.Errorf("get interface %d: %w", ifindex, err)
	}

	return &Processor{
		xsksMap:   xsksMap,
		handler:   handler,
		ifindex:   ifindex,
		queueID:   queueID,
		mac:       iface.HardwareAddr,
		guardMACs: make(map[uint32]net.HardwareAddr),
	}, nil
}

func (p *Processor) SetGuardMAC(guardIP net.IP, mac net.HardwareAddr) {
	ip4 := guardIP.To4()
	if ip4 == nil {
		return
	}
	key := binary.BigEndian.Uint32(ip4)

	p.mu.Lock()
	p.guardMACs[key] = mac
	p.mu.Unlock()
}

func (p *Processor) GetGuardMAC(guardIP net.IP) net.HardwareAddr {
	ip4 := guardIP.To4()
	if ip4 == nil {
		return nil
	}
	key := binary.BigEndian.Uint32(ip4)

	p.mu.RLock()
	mac := p.guardMACs[key]
	p.mu.RUnlock()

	if mac != nil {
		return mac
	}

	return generateMAC(guardIP)
}

func generateMAC(ip net.IP) net.HardwareAddr {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil
	}
	return net.HardwareAddr{0x02, 0x00, ip4[0], ip4[1], ip4[2], ip4[3]}
}

func (p *Processor) Run(ctx context.Context) error {
	// TODO: Implement actual AF_XDP socket setup using gvisor/xdp
	// This requires:
	// 1. Create XDP socket with xdp.NewSocket()
	// 2. Register socket FD in xsks_map
	// 3. Poll for packets in a loop
	// 4. Parse and handle each packet
	// 5. Optionally transmit response packets

	<-ctx.Done()
	return ctx.Err()
}

func (p *Processor) ProcessPacket(pkt *Packet) []byte {
	parsed := p.parsePacket(pkt)
	if parsed == nil {
		return nil
	}

	if p.handler != nil {
		return p.handler(parsed)
	}

	return nil
}

func (p *Processor) parsePacket(pkt *Packet) *ParsedPacket {
	data := pkt.Data
	if len(data) < 14 {
		return nil
	}

	parsed := &ParsedPacket{
		Raw:       data,
		Ifindex:   pkt.Ifindex,
		Timestamp: pkt.Timestamp,
		EthDst:    net.HardwareAddr(data[0:6]),
		EthSrc:    net.HardwareAddr(data[6:12]),
		EthProto:  binary.BigEndian.Uint16(data[12:14]),
	}

	payload := data[14:]

	switch parsed.EthProto {
	case EthTypeARP:
		p.parseARP(parsed, payload)
	case EthTypeIP:
		p.parseIP(parsed, payload)
	}

	return parsed
}

func (p *Processor) parseARP(parsed *ParsedPacket, data []byte) {
	if len(data) < 28 {
		return
	}

	parsed.IsARP = true
	parsed.ARPOp = binary.BigEndian.Uint16(data[6:8])
	parsed.ARPSha = net.HardwareAddr(append([]byte(nil), data[8:14]...))
	parsed.ARPSpa = net.IP(append([]byte(nil), data[14:18]...))
	parsed.ARPTha = net.HardwareAddr(append([]byte(nil), data[18:24]...))
	parsed.ARPTpa = net.IP(append([]byte(nil), data[24:28]...))
}

func (p *Processor) parseIP(parsed *ParsedPacket, data []byte) {
	if len(data) < 20 {
		return
	}

	ihl := int(data[0]&0x0f) * 4
	if ihl < 20 || len(data) < ihl {
		return
	}

	parsed.IsIP = true
	parsed.IPProto = data[9]
	parsed.IPSrc = net.IP(append([]byte(nil), data[12:16]...))
	parsed.IPDst = net.IP(append([]byte(nil), data[16:20]...))

	l4Data := data[ihl:]

	switch parsed.IPProto {
	case IPProtoTCP:
		if len(l4Data) >= 4 {
			parsed.SrcPort = binary.BigEndian.Uint16(l4Data[0:2])
			parsed.DstPort = binary.BigEndian.Uint16(l4Data[2:4])
		}
	case IPProtoUDP:
		if len(l4Data) >= 4 {
			parsed.SrcPort = binary.BigEndian.Uint16(l4Data[0:2])
			parsed.DstPort = binary.BigEndian.Uint16(l4Data[2:4])
		}
	}
}

func (p *Processor) BuildARPReply(request *ParsedPacket) []byte {
	if !request.IsARP || request.ARPOp != ARPOpRequest {
		return nil
	}

	guardMAC := p.GetGuardMAC(request.ARPTpa)
	if guardMAC == nil {
		return nil
	}

	reply := make([]byte, 42)

	copy(reply[0:6], request.EthSrc)
	copy(reply[6:12], guardMAC)
	binary.BigEndian.PutUint16(reply[12:14], EthTypeARP)

	binary.BigEndian.PutUint16(reply[14:16], 1)
	binary.BigEndian.PutUint16(reply[16:18], EthTypeIP)
	reply[18] = 6
	reply[19] = 4
	binary.BigEndian.PutUint16(reply[20:22], ARPOpReply)

	copy(reply[22:28], guardMAC)
	copy(reply[28:32], request.ARPTpa.To4())
	copy(reply[32:38], request.EthSrc)
	copy(reply[38:42], request.ARPSpa.To4())

	return reply
}
