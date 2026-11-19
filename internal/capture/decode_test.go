package capture

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/pcapgo"

	"netmore/internal/packet"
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
