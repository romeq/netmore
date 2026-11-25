package packet

import (
	"net/netip"
	"time"
)

const (
	FIN uint8 = 1 << iota
	SYN
	RST
	PSH
	ACK
	URG
	ECE
	CWR
)

const (
	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58
)

const (
	OptEOL       uint8 = 0
	OptNOP       uint8 = 1
	OptMSS       uint8 = 2
	OptWScale    uint8 = 3
	OptSACKPerm  uint8 = 4
	OptTimestamp uint8 = 8
)

type Option struct {
	Kind uint8
	Data []byte
}

type TCP struct {
	Flags   uint8
	Seq     uint32
	Ack     uint32
	Window  uint16
	Urgent  uint16
	Options []Option
}

func (t *TCP) Option(kind uint8) (Option, bool) {
	for _, o := range t.Options {
		if o.Kind == kind {
			return o, true
		}
	}
	return Option{}, false
}

func (t *TCP) MSS() (uint16, bool) {
	o, ok := t.Option(OptMSS)
	if !ok || len(o.Data) < 2 {
		return 0, false
	}
	return uint16(o.Data[0])<<8 | uint16(o.Data[1]), true
}

func (t *TCP) TSval() (uint32, bool) {
	o, ok := t.Option(OptTimestamp)
	if !ok || len(o.Data) < 8 {
		return 0, false
	}
	d := o.Data
	return uint32(d[0])<<24 | uint32(d[1])<<16 | uint32(d[2])<<8 | uint32(d[3]), true
}

// StackOptions reports whether the SYN carries options that only a real OS
// TCP stack (connect()) adds; raw-packet scanners rarely bother.
func (t *TCP) StackOptions() bool {
	for _, o := range t.Options {
		switch o.Kind {
		case OptSACKPerm, OptTimestamp, OptWScale:
			return true
		}
	}
	return false
}

type Inner struct {
	Src, Dst         netip.Addr
	Proto            uint8
	SrcPort, DstPort uint16
}

type ICMP struct {
	Type, Code uint8
	ID, Seq    uint16
	Inner      *Inner
}

type ICMPKind uint8

const (
	ICMPOther ICMPKind = iota
	EchoRequest
	EchoReply
	TimestampRequest
	TimestampReply
	MaskRequest
	MaskReply
	PortUnreach
	ProtoUnreach
	Unreachable
	TimeExceeded
)

type Packet struct {
	Time     time.Time
	SrcMAC   string
	Src, Dst netip.Addr
	TTL      uint8
	IPID     uint16
	DF       bool
	TOS      uint8
	Proto    uint8
	SrcPort  uint16
	DstPort  uint16
	TCP      *TCP
	ICMP     *ICMP
	Payload  []byte
	// Fragmented is set on a datagram that arrived in IP fragments and was
	// reassembled.
	Fragmented bool
}

func (p *Packet) ICMPKind() ICMPKind {
	if p.ICMP == nil {
		return ICMPOther
	}
	t, c := p.ICMP.Type, p.ICMP.Code
	if p.Proto == ProtoICMPv6 {
		switch t {
		case 128:
			return EchoRequest
		case 129:
			return EchoReply
		case 1:
			if c == 4 {
				return PortUnreach
			}
			return Unreachable
		case 3:
			return TimeExceeded
		case 4:
			if c == 1 {
				return ProtoUnreach
			}
		}
		return ICMPOther
	}
	switch t {
	case 8:
		return EchoRequest
	case 0:
		return EchoReply
	case 13:
		return TimestampRequest
	case 14:
		return TimestampReply
	case 17:
		return MaskRequest
	case 18:
		return MaskReply
	case 11:
		return TimeExceeded
	case 3:
		switch c {
		case 3:
			return PortUnreach
		case 2:
			return ProtoUnreach
		}
		return Unreachable
	}
	return ICMPOther
}

// UnreachReason names an ICMP destination-unreachable code the way nmap's
// --reason output does.
func (p *Packet) UnreachReason() string {
	if p.ICMP == nil {
		return "unknown"
	}
	c := p.ICMP.Code
	if p.Proto == ProtoICMPv6 {
		switch p.ICMP.Type {
		case 4:
			return "proto-unreach"
		case 1:
			switch c {
			case 0:
				return "net-unreach"
			case 1:
				return "admin-prohibited"
			case 3:
				return "host-unreach"
			case 4:
				return "port-unreach"
			}
		}
		return "unreach"
	}
	switch c {
	case 0:
		return "net-unreach"
	case 1:
		return "host-unreach"
	case 2:
		return "proto-unreach"
	case 3:
		return "port-unreach"
	case 9:
		return "net-prohibited"
	case 10:
		return "host-prohibited"
	case 13:
		return "admin-prohibited"
	}
	return "unreach"
}
