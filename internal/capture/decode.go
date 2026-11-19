package capture

import (
	"encoding/binary"
	"net"
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"netmore/internal/packet"
)

// Decoder turns raw link-layer frames into packet.Packet values. It is not
// safe for concurrent use; create one per capture source.
type Decoder struct {
	link       layers.LinkType
	maxPayload int

	ip4     layers.IPv4
	ip6     layers.IPv6
	tcp     layers.TCP
	udp     layers.UDP
	icmp4   layers.ICMPv4
	icmp6   layers.ICMPv6
	payload gopacket.Payload

	p4, p6  *gopacket.DecodingLayerParser
	decoded []gopacket.LayerType
}

func NewDecoder(link layers.LinkType, maxPayload int) *Decoder {
	d := &Decoder{link: link, maxPayload: maxPayload}
	d.p4 = gopacket.NewDecodingLayerParser(layers.LayerTypeIPv4, &d.ip4, &d.ip6, &d.tcp, &d.udp, &d.icmp4, &d.icmp6, &d.payload)
	d.p6 = gopacket.NewDecodingLayerParser(layers.LayerTypeIPv6, &d.ip4, &d.ip6, &d.tcp, &d.udp, &d.icmp4, &d.icmp6, &d.payload)
	d.p4.IgnoreUnsupported = true
	d.p6.IgnoreUnsupported = true
	return d
}

// network strips the link layer and returns the IP datagram and source MAC.
func (d *Decoder) network(data []byte) ([]byte, string) {
	switch d.link {
	case layers.LinkTypeEthernet:
		if len(data) < 14 {
			return nil, ""
		}
		mac := net.HardwareAddr(data[6:12]).String()
		off := 12
		for {
			if len(data) < off+2 {
				return nil, ""
			}
			et := binary.BigEndian.Uint16(data[off:])
			if et == 0x8100 || et == 0x88a8 {
				off += 4
				continue
			}
			if et != 0x0800 && et != 0x86dd {
				return nil, ""
			}
			return data[off+2:], mac
		}
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		if len(data) < 4 {
			return nil, ""
		}
		return data[4:], ""
	case layers.LinkTypeLinuxSLL:
		if len(data) < 16 {
			return nil, ""
		}
		mac := ""
		if n := int(binary.BigEndian.Uint16(data[4:6])); n == 6 {
			mac = net.HardwareAddr(data[6:12]).String()
		}
		return data[16:], mac
	case layers.LinkTypeLinuxSLL2:
		if len(data) < 20 {
			return nil, ""
		}
		mac := ""
		if data[11] == 6 {
			mac = net.HardwareAddr(data[12:18]).String()
		}
		return data[20:], mac
	case layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6, 12, 14:
		return data, ""
	}
	return nil, ""
}

func (d *Decoder) Decode(data []byte, ts time.Time) (*packet.Packet, bool) {
	ipdata, mac := d.network(data)
	if len(ipdata) < 20 {
		return nil, false
	}
	parser := d.p4
	if ipdata[0]>>4 == 6 {
		parser = d.p6
	} else if ipdata[0]>>4 != 4 {
		return nil, false
	}
	d.decoded = d.decoded[:0]
	_ = parser.DecodeLayers(ipdata, &d.decoded)
	if len(d.decoded) == 0 {
		return nil, false
	}

	p := &packet.Packet{Time: ts, SrcMAC: mac}
	var transportPayload []byte
	for _, lt := range d.decoded {
		switch lt {
		case layers.LayerTypeIPv4:
			p.Src, _ = netip.AddrFromSlice(d.ip4.SrcIP.To4())
			p.Dst, _ = netip.AddrFromSlice(d.ip4.DstIP.To4())
			p.TTL = d.ip4.TTL
			p.IPID = d.ip4.Id
			p.DF = d.ip4.Flags&layers.IPv4DontFragment != 0
			p.TOS = d.ip4.TOS
			p.Proto = uint8(d.ip4.Protocol)
			transportPayload = d.ip4.Payload
		case layers.LayerTypeIPv6:
			p.Src, _ = netip.AddrFromSlice(d.ip6.SrcIP)
			p.Dst, _ = netip.AddrFromSlice(d.ip6.DstIP)
			p.TTL = d.ip6.HopLimit
			p.TOS = d.ip6.TrafficClass
			p.Proto = uint8(d.ip6.NextHeader)
			transportPayload = d.ip6.Payload
		case layers.LayerTypeTCP:
			p.SrcPort, p.DstPort = uint16(d.tcp.SrcPort), uint16(d.tcp.DstPort)
			p.TCP = d.tcpInfo()
			transportPayload = d.tcp.Payload
		case layers.LayerTypeUDP:
			p.SrcPort, p.DstPort = uint16(d.udp.SrcPort), uint16(d.udp.DstPort)
			transportPayload = d.udp.Payload
		case layers.LayerTypeICMPv4:
			p.ICMP = &packet.ICMP{Type: d.icmp4.TypeCode.Type(), Code: d.icmp4.TypeCode.Code(), ID: d.icmp4.Id, Seq: d.icmp4.Seq}
			transportPayload = d.icmp4.Payload
			if p.ICMP.Type == 3 || p.ICMP.Type == 11 {
				p.ICMP.Inner = parseInner(transportPayload)
			}
		case layers.LayerTypeICMPv6:
			rest := d.icmp6.Payload
			p.ICMP = &packet.ICMP{Type: d.icmp6.TypeCode.Type(), Code: d.icmp6.TypeCode.Code()}
			switch p.ICMP.Type {
			case 128, 129:
				if len(rest) >= 4 {
					p.ICMP.ID = binary.BigEndian.Uint16(rest[0:2])
					p.ICMP.Seq = binary.BigEndian.Uint16(rest[2:4])
					rest = rest[4:]
				}
			case 1, 3, 4:
				if len(rest) >= 4 {
					p.ICMP.Inner = parseInner(rest[4:])
				}
			}
			transportPayload = rest
		}
	}
	if !p.Src.IsValid() || !p.Dst.IsValid() {
		return nil, false
	}
	if len(transportPayload) > 0 {
		n := min(len(transportPayload), d.maxPayload)
		p.Payload = append([]byte(nil), transportPayload[:n]...)
	}
	return p, true
}

func (d *Decoder) tcpInfo() *packet.TCP {
	t := &d.tcp
	var f uint8
	if t.FIN {
		f |= packet.FIN
	}
	if t.SYN {
		f |= packet.SYN
	}
	if t.RST {
		f |= packet.RST
	}
	if t.PSH {
		f |= packet.PSH
	}
	if t.ACK {
		f |= packet.ACK
	}
	if t.URG {
		f |= packet.URG
	}
	if t.ECE {
		f |= packet.ECE
	}
	if t.CWR {
		f |= packet.CWR
	}
	info := &packet.TCP{Flags: f, Seq: t.Seq, Ack: t.Ack, Window: t.Window, Urgent: t.Urgent}
	if len(t.Options) > 0 {
		info.Options = make([]packet.Option, 0, len(t.Options))
		for _, o := range t.Options {
			info.Options = append(info.Options, packet.Option{Kind: uint8(o.OptionType), Data: append([]byte(nil), o.OptionData...)})
		}
	}
	return info
}

// parseInner reads the original datagram quoted inside an ICMP error.
func parseInner(b []byte) *packet.Inner {
	if len(b) < 1 {
		return nil
	}
	in := &packet.Inner{}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return nil
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return nil
		}
		in.Proto = b[9]
		in.Src = netip.AddrFrom4([4]byte(b[12:16]))
		in.Dst = netip.AddrFrom4([4]byte(b[16:20]))
		l4 = b[ihl:]
	case 6:
		if len(b) < 40 {
			return nil
		}
		in.Proto = b[6]
		in.Src = netip.AddrFrom16([16]byte(b[8:24]))
		in.Dst = netip.AddrFrom16([16]byte(b[24:40]))
		l4 = b[40:]
	default:
		return nil
	}
	if (in.Proto == packet.ProtoTCP || in.Proto == packet.ProtoUDP) && len(l4) >= 4 {
		in.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		in.DstPort = binary.BigEndian.Uint16(l4[2:4])
	}
	return in
}
