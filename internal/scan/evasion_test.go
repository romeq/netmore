package scan

import (
	"encoding/binary"
	"net/netip"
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

// joined late, which hid a SYN probe sent from the same port afterwards.
func TestDataBeforeSYNDoesNotHideProbe(t *testing.T) {
	for _, answered := range []bool{true, false} {
		s := newSim(t, true)
		seqs := map[uint16]uint32{}
		for port := uint16(1); port <= 20; port++ {
			s.tcp(attacker, 41000, host, port, packet.ACK|packet.PSH, 64240, 50, nil, "x")
			seqs[port] = s.seq
			if answered {
				s.tcp(host, port, attacker, 41000, packet.RST, 0, 64, nil, "")
			}
		}
		s.step(time.Second)
		for port := uint16(1); port <= 20; port++ {
			s.seq = seqs[port] - 1 // the SYN reuses the ACK's sequence number
			s.tcp(attacker, 41000, host, port, packet.SYN, 1024, 50, nmapSynOpts, "")
			s.tcp(host, port, attacker, 41000, packet.RST|packet.ACK, 0, 64, nil, "")
		}
		r := s.final()
		if len(r.Techniques) == 0 || r.Techniques[0].Flag != "-sS" || r.Techniques[0].Ports != 20 {
			t.Errorf("answered=%v: techniques %+v", answered, r.Techniques)
		}
	}
}

// nmap -sA --data-length and --scanflags SYNACK.
func TestACKDataAndSYNACKScans(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint8
		opts  []packet.Option
		flag  string
		state string
	}{
		{"ACK with data", packet.ACK, nil, "-sA", "unfiltered"},
		{"SYN|ACK", packet.SYN | packet.ACK, nmapSynOpts, "--scanflags", "closed"},
	} {
		s := newSim(t, true)
		for port := uint16(1); port <= 20; port++ {
			payload := ""
			if tc.flags == packet.ACK {
				payload = "0123456789"
			}
			s.tcp(attacker, 41000, host, port, tc.flags, 1024, 50, tc.opts, payload)
			s.tcp(host, port, attacker, 41000, packet.RST, 0, 64, nil, "")
		}
		r := s.final()
		if len(r.Techniques) != 1 || r.Techniques[0].Flag != tc.flag || r.Count(tc.state) != 20 {
			t.Errorf("%s: techniques %+v, states %v", tc.name, r.Techniques, r.Targets[0].States)
		}
	}
}

// forged with this host's address (backscatter). Neither is a scan.
func TestJoinedConnectionsAndBackscatterAreQuiet(t *testing.T) {
	s := newSim(t, true)
	client := netip.MustParseAddr("203.0.113.9")
	for i := range 15 {
		port, sp := uint16(8000+i), uint16(52000+i)
		s.tcp(client, sp, host, port, packet.PSH|packet.ACK, 502, 52, linuxSynOpts[2:3], "GET /metrics HTTP/1.1\r\n")
		s.tcp(host, port, client, sp, packet.ACK, 510, 64, linuxSynOpts[2:3], "")
		s.tcp(client, sp, host, port, packet.ACK, 502, 52, linuxSynOpts[2:3], "more")
		s.tcp(host, port, client, sp, packet.PSH|packet.ACK, 510, 64, linuxSynOpts[2:3], "HTTP/1.1 200 OK\r\n")
	}
	victim := netip.MustParseAddr("192.0.2.80")
	for i := range 30 {
		s.step(time.Second)
		s.tcp(victim, 443, host, uint16(1024+i*977), packet.SYN|packet.ACK, 64240, 55, []packet.Option{{Kind: packet.OptMSS, Data: []byte{0x05, 0xb4}}}, "")
		s.tcp(host, uint16(1024+i*977), victim, 443, packet.RST, 0, 64, nil, "")
	}
	s.tr.Flush()
	if len(s.reports) != 0 {
		t.Fatalf("%d reports: %s", len(s.reports), s.reports[0].Output)
	}
}

// quietest are then reported early so a new scanner still gets a session.
func TestFullSessionTableAdmitsNewScanner(t *testing.T) {
	isLocal := func(a netip.Addr) bool { return a == host }
	var early int
	tr := NewTracker(Config{MaxSessions: 100}, isLocal, nil, func(r *Report) {
		if r.Final {
			early++
		}
	})
	at := t0
	syn := func(src netip.Addr, port int) {
		tr.Handle(&packet.Packet{Time: at, Src: src, Dst: host, Proto: packet.ProtoTCP, SrcPort: 1, DstPort: uint16(port),
			TCP: &packet.TCP{Flags: packet.SYN, Window: 1024, Options: nmapSynOpts}})
	}
	for i := range 100 {
		at = at.Add(time.Millisecond)
		for port := range 3 {
			syn(spoofed(i), port)
		}
	}
	if len(tr.sessions) != 100 || !tr.sessions[spoofed(0)].alerted {
		t.Fatalf("%d sessions", len(tr.sessions))
	}
	at = at.Add(2 * time.Second)
	late := netip.MustParseAddr("198.51.100.99")
	for port := range 12 {
		syn(late, port)
	}
	checkBounds(t, tr)
	if s := tr.sessions[late]; s == nil || !s.alerted || len(s.distinct) != 12 {
		t.Fatalf("late scanner exists=%v", s != nil)
	}
	if early == 0 || tr.sessions[spoofed(0)] != nil {
		t.Errorf("%d early reports; oldest still held=%v", early, tr.sessions[spoofed(0)] != nil)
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
