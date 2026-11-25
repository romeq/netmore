package capture

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/romeq/netmore/internal/packet"
)

// Decoder turns raw link-layer frames into packet.Packet values. It is not
// safe for concurrent use; create one per capture source.
type Decoder struct {
	link       layers.LinkType
	maxPayload int

	ip4     ipv4
	ip6     ipv6
	route   ip6ext
	dstopts ip6ext
	frag    ip6ext
	tcp     layers.TCP
	udp     layers.UDP
	icmp4   layers.ICMPv4
	icmp6   layers.ICMPv6
	payload gopacket.Payload

	p4, p6  *gopacket.DecodingLayerParser
	decoded []gopacket.LayerType
	frags   *defrag
}

func NewDecoder(link layers.LinkType, maxPayload int) *Decoder {
	// A reassembled datagram keeps its transport header and what Decode
	// keeps of the payload.
	d := &Decoder{link: link, maxPayload: maxPayload, frags: newDefrag(maxPayload + 128)}
	d.route.typ, d.dstopts.typ, d.frag.typ = layers.LayerTypeIPv6Routing, layers.LayerTypeIPv6Destination, layers.LayerTypeIPv6Fragment
	ls := []gopacket.DecodingLayer{&d.ip4, &d.ip6, &d.route, &d.dstopts, &d.frag, &d.tcp, &d.udp, &d.icmp4, &d.icmp6, &d.payload}
	d.p4 = gopacket.NewDecodingLayerParser(layers.LayerTypeIPv4, ls...)
	d.p6 = gopacket.NewDecodingLayerParser(layers.LayerTypeIPv6, ls...)
	d.p4.IgnoreUnsupported = true
	d.p6.IgnoreUnsupported = true
	return d
}

// ipv4 and ipv6 end the parse at an encapsulated IP header (IPv4-in-IPv4,
// 6in4, 4in6, 6in6): the packet counts as its outer protocol. The inner
// source is whatever the sender wrote, and this host's stack never accepted
// that packet, so reading it would let anyone, even behind source-address
// filtering, have an address of their choice reported and banned.
type ipv4 struct{ layers.IPv4 }

func (ip *ipv4) NextLayerType() gopacket.LayerType {
	return untunneled(ip.Protocol, ip.IPv4.NextLayerType())
}

type ipv6 struct{ layers.IPv6 }

// next is the protocol after the fixed header and any hop-by-hop options,
// which layers.IPv6 decodes as part of itself.
func (ip *ipv6) next() layers.IPProtocol {
	if ip.HopByHop != nil {
		return ip.HopByHop.NextHeader
	}
	return ip.NextHeader
}

func (ip *ipv6) NextLayerType() gopacket.LayerType {
	return untunneled(ip.next(), ip.IPv6.NextLayerType())
}

func untunneled(next layers.IPProtocol, lt gopacket.LayerType) gopacket.LayerType {
	if next == layers.IPProtocolIPv4 || next == layers.IPProtocolIPv6 {
		return gopacket.LayerTypeZero
	}
	return lt
}

// ip6ext skips an IPv6 routing or destination options header, or a fragment
// header that fragments nothing (an atomic fragment), as the host's stack
// does on its way to the transport header. Probes behind one would otherwise
// not count as port probes.
type ip6ext struct {
	layers.BaseLayer
	typ  gopacket.LayerType
	next layers.IPProtocol
	frag bool // a real fragment: the transport header may be cut, as with IPv4
}

func (h *ip6ext) CanDecode() gopacket.LayerClass { return h.typ }

func (h *ip6ext) NextLayerType() gopacket.LayerType {
	if h.frag {
		return gopacket.LayerTypeFragment
	}
	return untunneled(h.next, h.next.LayerType())
}

func (h *ip6ext) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	if len(data) < 8 {
		df.SetTruncated()
		return errors.New("IPv6 extension header truncated")
	}
	n := 8
	if h.typ == layers.LayerTypeIPv6Fragment {
		// Offset (13 bits), 2 reserved bits, more-fragments flag.
		h.frag = binary.BigEndian.Uint16(data[2:4])&0xfff9 != 0
	} else if n = (int(data[1]) + 1) * 8; len(data) < n {
		df.SetTruncated()
		return errors.New("IPv6 extension header truncated")
	}
	h.next = layers.IPProtocol(data[0])
	h.BaseLayer = layers.BaseLayer{Contents: data[:n], Payload: data[n:]}
	return nil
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
	fragmented := false
	if f, ok := fragmentOf(ipdata); ok {
		if ipdata = d.frags.add(f, ts); ipdata == nil {
			return nil, false
		}
		fragmented = true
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

	p := &packet.Packet{Time: ts, SrcMAC: mac, Fragmented: fragmented}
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
			if p.Src.Is4In6() || p.Dst.Is4In6() {
				// Not valid on the wire (RFC 4291 2.5.5.2); unmapped, it
				// would name an IPv4 host that sent nothing.
				return nil, false
			}
			p.TTL = d.ip6.HopLimit
			p.TOS = d.ip6.TrafficClass
			p.Proto = uint8(d.ip6.next())
			transportPayload = d.ip6.Payload
		case layers.LayerTypeIPv6Routing, layers.LayerTypeIPv6Destination, layers.LayerTypeIPv6Fragment:
			h := d.ext(lt)
			p.Proto = uint8(h.next)
			transportPayload = h.Payload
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

func (d *Decoder) ext(lt gopacket.LayerType) *ip6ext {
	switch lt {
	case layers.LayerTypeIPv6Routing:
		return &d.route
	case layers.LayerTypeIPv6Destination:
		return &d.dstopts
	}
	return &d.frag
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
		// Hop-by-hop, routing and destination options, as Decode skips them.
		for hops := 0; hops < 8 && (in.Proto == 0 || in.Proto == 43 || in.Proto == 60) && len(l4) >= 8; hops++ {
			n := (int(l4[1]) + 1) * 8
			if len(l4) < n {
				break
			}
			in.Proto, l4 = l4[0], l4[n:]
		}
	default:
		return nil
	}
	if (in.Proto == packet.ProtoTCP || in.Proto == packet.ProtoUDP) && len(l4) >= 4 {
		in.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		in.DstPort = binary.BigEndian.Uint16(l4[2:4])
	}
	return in
}
