package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/romeq/netmore/internal/packet"
)

func serialize(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var (
	macA = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	macB = net.HardwareAddr{0x02, 0, 0, 0, 0, 2}
	ipA  = net.IP{198, 51, 100, 23}
	ipB  = net.IP{10, 0, 0, 5}
)

func nmapSYN(t *testing.T) []byte {
	eth := &layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 47, Id: 4321, Protocol: layers.IPProtocolTCP, SrcIP: ipA, DstIP: ipB}
	tcp := &layers.TCP{SrcPort: 41000, DstPort: 22, SYN: true, Seq: 77, Window: 1024,
		Options: []layers.TCPOption{{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}}}}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	return serialize(t, eth, ip, tcp)
}

func TestDecodeEthernetTCP(t *testing.T) {
	d := NewDecoder(layers.LinkTypeEthernet, 512)
	p, ok := d.Decode(nmapSYN(t), time.Unix(1, 0))
	if !ok {
		t.Fatal("not decoded")
	}
	if p.Src.String() != "198.51.100.23" || p.Dst.String() != "10.0.0.5" || p.DstPort != 22 || p.TTL != 47 || p.IPID != 4321 {
		t.Errorf("%+v", p)
	}
	if p.TCP.Flags != packet.SYN || p.TCP.Window != 1024 || p.SrcMAC != macA.String() {
		t.Errorf("tcp %+v mac %s", p.TCP, p.SrcMAC)
	}
	if mss, ok := p.TCP.MSS(); !ok || mss != 1460 || len(p.TCP.Options) != 1 {
		t.Errorf("options %+v", p.TCP.Options)
	}
}

func TestDecodeICMPPortUnreachable(t *testing.T) {
	innerIP := &layers.IPv4{Version: 4, TTL: 50, Protocol: layers.IPProtocolUDP, SrcIP: ipA, DstIP: ipB}
	innerUDP := &layers.UDP{SrcPort: 53000, DstPort: 161}
	_ = innerUDP.SetNetworkLayerForChecksum(innerIP)
	inner := serialize(t, innerIP, innerUDP)
	frame := serialize(t,
		&layers.Ethernet{SrcMAC: macB, DstMAC: macA, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: ipB, DstIP: ipA},
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(3, 3)},
		gopacket.Payload(inner))
	p, ok := NewDecoder(layers.LinkTypeEthernet, 512).Decode(frame, time.Unix(1, 0))
	if !ok || p.ICMPKind() != packet.PortUnreach || p.ICMP.Inner == nil {
		t.Fatalf("%+v", p)
	}
	in := p.ICMP.Inner
	if in.Src.String() != "198.51.100.23" || in.Proto != packet.ProtoUDP || in.SrcPort != 53000 || in.DstPort != 161 {
		t.Errorf("inner %+v", in)
	}
}

func TestDecodeIPv6AndLoopback(t *testing.T) {
	src, dst := net.ParseIP("2001:db8::23"), net.ParseIP("2001:db8::5")
	ip6 := &layers.IPv6{Version: 6, HopLimit: 60, NextHeader: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
	tcp := &layers.TCP{SrcPort: 1, DstPort: 443, FIN: true, PSH: true, URG: true, Window: 2048}
	_ = tcp.SetNetworkLayerForChecksum(ip6)
	frame := serialize(t, &layers.Loopback{Family: layers.ProtocolFamilyIPv6BSD}, ip6, tcp)
	p, ok := NewDecoder(layers.LinkTypeNull, 512).Decode(frame, time.Unix(1, 0))
	if !ok || p.Dst.String() != "2001:db8::5" || p.TCP.Flags != packet.FIN|packet.PSH|packet.URG || p.TTL != 60 {
		t.Fatalf("%+v", p)
	}
}

func TestOpenFileReadsPcap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.pcap")
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	_ = w.WriteFileHeader(65535, layers.LinkTypeEthernet)
	data := nmapSYN(t)
	_ = w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(data), Length: len(data)}, data)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, ci, err := f.ReadPacketData()
	if err != nil || !bytes.Equal(got, data) || ci.Timestamp.Unix() != 100 {
		t.Fatalf("err=%v", err)
	}
}

func TestPickInterface(t *testing.T) {
	addr := []pcap.InterfaceAddress{{}}
	devs := []pcap.Interface{
		{Name: "docker0", Addresses: addr},
		{Name: "kube-ipvs0", Addresses: addr},
		{Name: "wg0", Addresses: addr},
		{Name: "eth0", Addresses: addr},
		{Name: "lo", Flags: 0x1, Addresses: addr},
	}
	for _, tc := range []struct {
		routes []string
		want   string
	}{
		{[]string{"wg0", "eth0"}, "eth0"}, // physical default route beats a VPN one
		{[]string{"wg0"}, "wg0"},          // VPN is the only default route
		{nil, "eth0"},                     // no routing info: skip container bridges and VPNs
		{[]string{"missing0"}, "eth0"},
	} {
		if got, err := pickInterface(tc.routes, devs); err != nil || got != tc.want {
			t.Errorf("routes %v: got %q, %v; want %q", tc.routes, got, err, tc.want)
		}
	}
	if got, _ := pickInterface(nil, devs[:2]); got != "docker0" {
		t.Errorf("only virtual interfaces: got %q", got)
	}
}

// ip6raw builds a raw IPv6 datagram: fixed header, then exts (each already
// framed), then l4 behind next.
func ip6raw(src, dst net.IP, first uint8, exts, l4 []byte) []byte {
	b := make([]byte, 40, 40+len(exts)+len(l4))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(exts)+len(l4)))
	b[6], b[7] = first, 64
	copy(b[8:24], src.To16())
	copy(b[24:40], dst.To16())
	return append(append(b, exts...), l4...)
}

func synBytes(t *testing.T, src, dst net.IP) []byte {
	ip6 := &layers.IPv6{Version: 6, NextHeader: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
	tcp := &layers.TCP{SrcPort: 41000, DstPort: 22, SYN: true, Window: 1024}
	_ = tcp.SetNetworkLayerForChecksum(ip6)
	return serialize(t, tcp)
}

// A tunnelled packet's inner source never reached this host's stack; it must
// not be reported as the sender.
func TestDecodeTunnelKeepsOuterSource(t *testing.T) {
	outer4, spoofed4 := net.IP{198, 51, 100, 7}, net.IP{203, 0, 113, 50}
	src6, dst6, spoofed6 := net.ParseIP("2001:db8::7"), net.ParseIP("2001:db8::5"), net.ParseIP("2001:db8:bad::1")
	syn := func(ip gopacket.NetworkLayer) *layers.TCP {
		tcp := &layers.TCP{SrcPort: 1, DstPort: 22, SYN: true, Window: 1024}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		return tcp
	}
	eth := func(et uint16) []byte {
		return binary.BigEndian.AppendUint16(append(append([]byte(nil), macB...), macA...), et)
	}
	eth4, eth6 := eth(0x0800), eth(0x86dd)
	inner4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: spoofed4, DstIP: ipB}
	inner6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: spoofed6, DstIP: dst6}
	for name, tc := range map[string]struct {
		frame []byte
		src   string
		proto uint8
	}{
		"ipip": {append(eth4, serialize(t, &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolIPv4, SrcIP: outer4, DstIP: ipB},
			inner4, syn(inner4))...), "198.51.100.7", 4},
		"6in4": {append(eth4, serialize(t, &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolIPv6, SrcIP: outer4, DstIP: ipB},
			inner6, syn(inner6))...), "198.51.100.7", 41},
		"6in6":                {append(eth6, ip6raw(src6, dst6, 41, nil, serialize(t, inner6, syn(inner6)))...), "2001:db8::7", 41},
		"4in6 behind options": {append(eth6, ip6raw(src6, dst6, 60, []byte{4, 0, 1, 4, 0, 0, 0, 0}, serialize(t, inner4, syn(inner4)))...), "2001:db8::7", 4},
	} {
		p, ok := NewDecoder(layers.LinkTypeEthernet, 512).Decode(tc.frame, time.Unix(1, 0))
		if !ok || p.Src.String() != tc.src || p.Proto != tc.proto || p.TCP != nil {
			t.Errorf("%s: ok=%v %+v", name, ok, p)
		}
	}
}

// The host's stack skips these extension headers, so a probe behind them is
// still a port probe.
func TestDecodeIPv6ExtensionHeaders(t *testing.T) {
	src, dst := net.ParseIP("2001:db8::23"), net.ParseIP("2001:db8::5")
	syn := synBytes(t, src, dst)
	pad := func(next uint8) []byte { return []byte{next, 0, 1, 4, 0, 0, 0, 0} } // PadN
	for name, tc := range map[string]struct {
		first uint8
		exts  []byte
		tcp   bool
		proto uint8
	}{
		"hop-by-hop":           {0, pad(6), true, 6},
		"destination options":  {60, pad(6), true, 6},
		"routing then options": {43, append([]byte{60, 0, 0, 0, 0, 0, 0, 0}, pad(6)...), true, 6},
		"atomic fragment":      {44, []byte{6, 0, 0, 0, 0, 0, 0, 1}, true, 6},
		"truncated options":    {60, []byte{6, 4, 1, 4, 0, 0, 0, 0}, false, 60},
	} {
		p, ok := NewDecoder(layers.LinkTypeRaw, 512).Decode(ip6raw(src, dst, tc.first, tc.exts, syn), time.Unix(1, 0))
		if !ok || (p.TCP != nil) != tc.tcp || p.Proto != tc.proto || tc.tcp && (p.DstPort != 22 || p.TCP.Flags != packet.SYN) {
			t.Errorf("%s: ok=%v %+v", name, ok, p)
		}
	}
	// Until a datagram is complete, its fragments decode to nothing.
	for name, ext := range map[string][]byte{"first fragment": {6, 0, 0, 1, 0, 0, 0, 1}, "later fragment": {6, 0, 0, 8, 0, 0, 0, 1}} {
		if p, ok := NewDecoder(layers.LinkTypeRaw, 512).Decode(ip6raw(src, dst, 44, ext, syn), time.Unix(1, 0)); ok {
			t.Errorf("%s: decoded %+v", name, p)
		}
	}
	// An ICMPv6 error quoting such a probe names the probe's transport.
	inner := ip6raw(src, dst, 60, pad(17), []byte{0xa0, 0x00, 0x00, 0xa1, 0, 8, 0, 0})
	icmp := append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, inner...)
	p, ok := NewDecoder(layers.LinkTypeRaw, 512).Decode(ip6raw(dst, src, 58, nil, icmp), time.Unix(1, 0))
	if !ok || p.ICMP == nil || p.ICMP.Inner == nil || p.ICMP.Inner.Proto != packet.ProtoUDP || p.ICMP.Inner.DstPort != 161 {
		t.Fatalf("icmp %+v", p)
	}
}

func TestDecodeRejectsMappedIPv6Sources(t *testing.T) {
	mapped, dst := net.ParseIP("::ffff:203.0.113.50"), net.ParseIP("2001:db8::5")
	frame := ip6raw(mapped, dst, 6, nil, synBytes(t, mapped, dst))
	if p, ok := NewDecoder(layers.LinkTypeRaw, 512).Decode(frame, time.Unix(1, 0)); ok {
		t.Fatalf("decoded %+v", p)
	}
}

// FuzzDecode feeds arbitrary frames to every link type the decoder knows.
// Besides not panicking, a decoded packet must be internally consistent,
// since the tracker trusts it.
func FuzzDecode(f *testing.F) {
	t := &testing.T{}
	src, dst := net.ParseIP("2001:db8::23"), net.ParseIP("2001:db8::5")
	f.Add(uint8(0), nmapSYN(t))
	f.Add(uint8(1), ip6raw(src, dst, 0, []byte{6, 0, 1, 4, 0, 0, 0, 0}, synBytes(t, src, dst)))
	f.Add(uint8(1), ip6raw(src, dst, 44, []byte{60, 0, 0, 0, 0, 0, 0, 1}, []byte{6, 0, 1, 4, 0, 0, 0, 0}))
	f.Add(uint8(1), ip6raw(src, dst, 58, nil, []byte{1, 4, 0, 0, 0, 0, 0, 0, 0x60}))
	f.Add(uint8(2), []byte{0, 0, 0, 2, 0x45, 0, 0, 20})
	// Fragments of one datagram, concatenated: the fuzzer splits and
	// reorders them across inputs, which share the decoders.
	for _, v6 := range []bool{false, true} {
		for _, fr := range fragments(synDatagram(t, v6), 8) {
			f.Add(uint8(1), fr)
		}
	}
	links := []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeRaw, layers.LinkTypeNull, layers.LinkTypeLoop,
		layers.LinkTypeLinuxSLL, layers.LinkTypeLinuxSLL2, layers.LinkTypeIPv4, layers.LinkTypeIPv6, 12, 14}
	decoders := make([]*Decoder, len(links))
	for i, l := range links {
		decoders[i] = NewDecoder(l, 64)
	}
	f.Fuzz(func(t *testing.T, link uint8, frame []byte) {
		d := decoders[int(link)%len(decoders)]
		p, ok := d.Decode(frame, time.Unix(1, 0))
		if len(d.frags.queues) > maxFragQueues || len(d.frags.order) > 2*maxFragQueues {
			t.Fatalf("%d fragmented datagrams held", len(d.frags.queues))
		}
		if !ok {
			return
		}
		switch {
		case !p.Src.IsValid() || !p.Dst.IsValid() || p.Src.Is4() != p.Dst.Is4():
			t.Fatalf("addresses %v -> %v", p.Src, p.Dst)
		case p.Src.Is4In6() || p.Dst.Is4In6():
			t.Fatalf("mapped address %v -> %v", p.Src, p.Dst)
		case len(p.Payload) > 64:
			t.Fatalf("payload %d bytes", len(p.Payload))
		case p.TCP != nil && p.Proto != packet.ProtoTCP:
			t.Fatalf("tcp header with protocol %d", p.Proto)
		case p.ICMP != nil && p.Proto != packet.ProtoICMP && p.Proto != packet.ProtoICMPv6:
			t.Fatalf("icmp header with protocol %d", p.Proto)
		case p.Proto == 4 || p.Proto == 41:
			if p.TCP != nil || p.ICMP != nil {
				t.Fatalf("decoded inside a tunnel: %+v", p)
			}
		}
		if p.TCP != nil {
			_, _ = p.TCP.MSS()
			_, _ = p.TCP.TSval()
		}
		_ = p.ICMPKind()
		_ = p.UnreachReason()
	})
}

// fakeHandle fails the test when used after Close or from two goroutines at
// once, which with a real pcap handle is memory corruption in libpcap.
type fakeHandle struct {
	t      *testing.T
	busy   atomic.Bool
	closed atomic.Bool
	stats  atomic.Int32
}

func (h *fakeHandle) enter() {
	if h.closed.Load() {
		h.t.Error("handle used after Close")
	}
	if !h.busy.CompareAndSwap(false, true) {
		h.t.Error("handle used concurrently")
	}
}
func (h *fakeHandle) leave() { h.busy.Store(false) }

func (h *fakeHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	h.enter()
	defer h.leave()
	time.Sleep(time.Millisecond)
	return nil, gopacket.CaptureInfo{}, pcap.NextErrorTimeoutExpired
}
func (h *fakeHandle) LinkType() layers.LinkType { return layers.LinkTypeEthernet }
func (h *fakeHandle) Stats() (*pcap.Stats, error) {
	h.enter()
	defer h.leave()
	h.stats.Add(1)
	return &pcap.Stats{PacketsReceived: 10, PacketsDropped: 2, PacketsIfDropped: 1}, nil
}
func (h *fakeHandle) Close() { h.enter(); h.closed.Store(true); h.leave() }

func TestLiveStatsNeverTouchesTheHandle(t *testing.T) {
	h := &fakeHandle{t: t}
	l := &Live{h: h, name: "eth0"}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer l.Close()
		_ = Run(ctx, l, 64, make(chan *packet.Packet, 1), false, nil)
	}()
	for ctx.Err() == nil {
		l.Stats()
	}
	<-done
	if recv, drop := l.Stats(); recv != 10 || drop != 3 || h.stats.Load() != 1 {
		t.Errorf("stats %d/%d after %d handle calls", recv, drop, h.stats.Load())
	}
}

// FuzzReadFile feeds arbitrary pcap and pcapng files to what
// `netmore analyze -r` reads them with.
func FuzzReadFile(f *testing.F) {
	if b, err := os.ReadFile("../scan/testdata/nmap_fin.pcap"); err == nil {
		f.Add(b[:min(len(b), 4096)])
	}
	// pcapng: a section header block, then an interface description.
	f.Add([]byte("\x0a\x0d\x0d\x0a\x1c\x00\x00\x00\x4d\x3c\x2b\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00" +
		"\x01\x00\x00\x00\x14\x00\x00\x00\x01\x00\x00\x00\x00\x00\x04\x00\x14\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		src, err := readerOf(bytes.NewReader(b))
		if err != nil {
			return
		}
		dec := NewDecoder(src.LinkType(), 64)
		for range 1000 {
			data, ci, err := src.ReadPacketData()
			if err != nil {
				return
			}
			dec.Decode(data, ci.Timestamp)
		}
	})
}
