package bpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf/ringbuf"
)

type EventType uint16

const (
	EventTypeBroadcast  EventType = 1
	EventTypeMulticast  EventType = 2
	EventTypeGuardHit   EventType = 3
	EventTypeARPRequest EventType = 4
	EventTypeARPReply   EventType = 5
)

func (e EventType) String() string {
	switch e {
	case EventTypeBroadcast:
		return "BROADCAST"
	case EventTypeMulticast:
		return "MULTICAST"
	case EventTypeGuardHit:
		return "GUARD_HIT"
	case EventTypeARPRequest:
		return "ARP_REQUEST"
	case EventTypeARPReply:
		return "ARP_REPLY"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", e)
	}
}

type Event struct {
	TimestampNs uint64
	Ifindex     uint32
	EventType   EventType
	VlanID      uint16
	SrcMAC      net.HardwareAddr
	DstMAC      net.HardwareAddr
	EthProto    uint16
	SrcIP       net.IP
	DstIP       net.IP
	IPProto     uint8
	SrcPort     uint16
	DstPort     uint16
	PktLen      uint16
}

type EventHandler func(event *Event)

type RingbufConsumer struct {
	reader  *ringbuf.Reader
	handler EventHandler
}

func NewRingbufConsumer(loader *Loader, handler EventHandler) (*RingbufConsumer, error) {
	eventsMap := loader.EventsMap()
	if eventsMap == nil {
		return nil, errors.New("events map not loaded")
	}

	reader, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		return nil, fmt.Errorf("create ringbuf reader: %w", err)
	}

	return &RingbufConsumer{
		reader:  reader,
		handler: handler,
	}, nil
}

func (c *RingbufConsumer) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		record, err := c.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("read ringbuf: %w", err)
		}

		event, err := parseEvent(record.RawSample)
		if err != nil {
			continue
		}

		if c.handler != nil {
			c.handler(event)
		}
	}
}

func (c *RingbufConsumer) Close() error {
	return c.reader.Close()
}

func parseEvent(data []byte) (*Event, error) {
	if len(data) < 44 {
		return nil, fmt.Errorf("event too short: %d bytes", len(data))
	}

	event := &Event{
		TimestampNs: binary.LittleEndian.Uint64(data[0:8]),
		Ifindex:     binary.LittleEndian.Uint32(data[8:12]),
		EventType:   EventType(binary.LittleEndian.Uint16(data[12:14])),
		VlanID:      binary.LittleEndian.Uint16(data[14:16]),
		SrcMAC:      net.HardwareAddr(append([]byte(nil), data[16:22]...)),
		DstMAC:      net.HardwareAddr(append([]byte(nil), data[22:28]...)),
		EthProto:    binary.LittleEndian.Uint16(data[28:30]),
		SrcIP:       net.IP(append([]byte(nil), data[32:36]...)),
		DstIP:       net.IP(append([]byte(nil), data[36:40]...)),
		IPProto:     data[40],
		SrcPort:     binary.BigEndian.Uint16(data[42:44]),
		DstPort:     binary.BigEndian.Uint16(data[44:46]),
		PktLen:      binary.LittleEndian.Uint16(data[46:48]),
	}

	return event, nil
}
