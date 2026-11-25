package scan

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/romeq/netmore/internal/capture"
	"github.com/romeq/netmore/internal/packet"
)

// still a port scan: the ports are reported, from the first one.
func TestOSShapedPortScan(t *testing.T) {
	s := newSim(t, true)
	open := map[uint16]bool{3: true, 22: true}
	for port := uint16(1); port <= 30; port++ {
		s.step(10 * time.Millisecond)
		// T5's shape: a SYN with window 31337.
		s.tcp(attacker, 40000+port, host, port, packet.SYN, 31337, 50, osOpts, "")
		if open[port] {
			s.tcp(host, port, attacker, 40000+port, packet.SYN|packet.ACK, 64240, 64, linuxSynOpts, "")
		} else {
			s.tcp(host, port, attacker, 40000+port, packet.RST|packet.ACK, 0, 64, nil, "")
		}
	}
	for port := uint16(100); port < 115; port++ {
		s.step(10 * time.Millisecond)
		s.udp(attacker, 41000, host, port, 50, strings.Repeat("C", 300)) // U1's shape
		s.icmp(host, attacker, 3, 3, 0, 0, &packet.Inner{Src: attacker, Dst: host, Proto: packet.ProtoUDP, SrcPort: 41000, DstPort: port}, nil)
	}
	r := s.final()
	if r.OSDetection != nil {
		t.Errorf("os detection %+v", r.OSDetection)
	}
	if r.PortsProbed != 45 || r.Count("open") != 2 || r.Count("closed") != 43 {
		t.Fatalf("%d ports probed, states %v", r.PortsProbed, r.Targets[0].States)
	}
	// Port 3 was among the probes taken for OS detection at first.
	if p := portOf(r, 3, "tcp"); p == nil || p.State != "open" {
		t.Errorf("3/tcp = %+v", p)
	}
	if p := portOf(r, 22, "tcp"); p == nil || p.State != "open" {
		t.Errorf("22/tcp = %+v", p)
	}
}

// UDP port; those probes add no rows to the port table.
func TestOSDetectionAddsNoPorts(t *testing.T) {
	s := newSim(t, true)
	for port := uint16(20); port < 32; port++ {
		s.tcp(attacker, 41000, host, port, packet.SYN, 1024, 50, nmapSynOpts, "")
		if port == 22 {
			s.tcp(host, port, attacker, 41000, packet.SYN|packet.ACK, 64240, 64, linuxSynOpts, "")
		} else {
			s.tcp(host, port, attacker, 41000, packet.RST|packet.ACK, 0, 64, nil, "")
		}
	}
	s.step(time.Second)
	for i, w := range []uint16{1, 63, 4, 16} {
		s.tcp(attacker, uint16(60000+i), host, 22, packet.SYN, w, 50, osOpts, "")
		s.tcp(host, 22, attacker, uint16(60000+i), packet.SYN|packet.ACK, 64240, 64, linuxSynOpts, "")
	}
	s.tcp(attacker, 60010, host, 22, 0, 128, 50, osOpts, "")
	s.tcp(attacker, 60013, host, 1, packet.SYN, 31337, 50, osOpts, "")
	s.tcp(host, 1, attacker, 60013, packet.RST|packet.ACK, 0, 64, nil, "")
	s.tcp(attacker, 60015, host, 1, packet.FIN|packet.PSH|packet.URG, 65535, 50, osOpts, "")
	s.tcp(host, 1, attacker, 60015, packet.RST|packet.ACK, 0, 64, nil, "")
	s.udp(attacker, 60020, host, 40125, 50, strings.Repeat("C", 300))
	s.icmp(host, attacker, 3, 3, 0, 0, &packet.Inner{Src: attacker, Dst: host, Proto: packet.ProtoUDP, SrcPort: 60020, DstPort: 40125}, nil)
	r := s.final()
	if r.OSDetection == nil || len(r.OSDetection.Sent) != 8 || len(r.OSDetection.Answered) != 7 {
		t.Fatalf("os = %+v", r.OSDetection)
	}
	if r.PortsProbed != 12 || len(r.Techniques) != 1 || portOf(r, 1, "tcp") != nil || portOf(r, 40125, "udp") != nil {
		t.Errorf("%d ports probed, techniques %+v", r.PortsProbed, r.Techniques)
	}
}

// and answers them, so the scan is reconstructed from the datagrams.
func TestFragmentedScan(t *testing.T) {
	dec := capture.NewDecoder(layers.LinkTypeRaw, 512)
	s := newSim(t, true)
	for port := uint16(1); port <= 20; port++ {
		ip := &layers.IPv4{Version: 4, TTL: 50, Id: port, Protocol: layers.IPProtocolTCP, SrcIP: attacker.AsSlice(), DstIP: host.AsSlice()}
		tcp := &layers.TCP{SrcPort: 41000, DstPort: layers.TCPPort(port), SYN: true, Seq: 77, Window: 1024,
			Options: []layers.TCPOption{{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}}}}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, ip, tcp); err != nil {
			t.Fatal(err)
		}
		dg := buf.Bytes()
		for off := 20; off < len(dg); off += 8 {
			end := min(off+8, len(dg))
			f := append(append([]byte(nil), dg[:20]...), dg[off:end]...)
			binary.BigEndian.PutUint16(f[2:4], uint16(len(f)))
			fo := uint16(off-20) / 8
			if end < len(dg) {
				fo |= 0x2000
			}
			binary.BigEndian.PutUint16(f[6:8], fo)
			if p, ok := dec.Decode(f, s.now); ok {
				s.tr.Handle(p)
			}
		}
		s.tcp(host, port, attacker, 41000, packet.RST|packet.ACK, 0, 64, nil, "")
	}
	r := s.final()
	if r.Command != "nmap -sS -f -p 1-20 10.0.0.5" || r.Count("closed") != 20 {
		t.Errorf("command %q, states %v", r.Command, r.Targets[0].States)
	}
}
