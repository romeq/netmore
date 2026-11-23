package scan

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/packet"
)

var (
	attacker = netip.MustParseAddr("198.51.100.23")
	host     = netip.MustParseAddr("10.0.0.5")
	t0       = time.Date(2026, 11, 19, 8, 30, 0, 0, time.UTC)

	nmapSynOpts  = []packet.Option{{Kind: packet.OptMSS, Data: []byte{0x05, 0xb4}}}
	linuxSynOpts = []packet.Option{
		{Kind: packet.OptMSS, Data: []byte{0x05, 0xb4}},
		{Kind: packet.OptSACKPerm},
		{Kind: packet.OptTimestamp, Data: []byte{0, 0, 1, 0, 0, 0, 0, 0}},
		{Kind: packet.OptNOP},
		{Kind: packet.OptWScale, Data: []byte{7}},
	}
	osOpts = []packet.Option{
		{Kind: packet.OptWScale, Data: []byte{10}},
		{Kind: packet.OptNOP},
		{Kind: packet.OptMSS, Data: []byte{0x01, 0x09}},
		{Kind: packet.OptTimestamp, Data: []byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0}},
		{Kind: packet.OptSACKPerm},
	}
)

type sim struct {
	t       *testing.T
	now     time.Time
	tr      *Tracker
	reports []*Report
	seq     uint32
	// conns holds each SYN-ACK's sequence number and the bytes its sender
	// sent after it, keyed by (responder, initiator), so the initiator's
	// ACKs acknowledge them as a real stack's do.
	conns map[[2]netip.AddrPort]*simConn
}

type simConn struct{ isn, sent uint32 }

func newSim(t *testing.T, local bool) *sim {
	s := &sim{t: t, now: t0, seq: 1000, conns: map[[2]netip.AddrPort]*simConn{}}
	var isLocal func(netip.Addr) bool
	if local {
		isLocal = func(a netip.Addr) bool { return a == host }
	}
	s.tr = NewTracker(Config{LocalOS: "Linux 6.8"}, isLocal, nil, func(r *Report) { s.reports = append(s.reports, r) })
	return s
}

func (s *sim) step(d time.Duration) { s.now = s.now.Add(d) }

func (s *sim) tcp(src netip.Addr, sport uint16, dst netip.Addr, dport uint16, flags uint8, win uint16, ttl uint8, opts []packet.Option, payload string) {
	s.seq++
	p := &packet.Packet{
		Time: s.now, Src: src, Dst: dst, TTL: ttl, Proto: packet.ProtoTCP, SrcPort: sport, DstPort: dport,
		TCP: &packet.TCP{Flags: flags, Seq: s.seq, Window: win, Options: opts},
	}
	if payload != "" {
		p.Payload = []byte(payload)
	}
	from, to := netip.AddrPortFrom(src, sport), netip.AddrPortFrom(dst, dport)
	switch {
	case flags&(packet.SYN|packet.ACK) == packet.SYN|packet.ACK:
		s.conns[[2]netip.AddrPort{from, to}] = &simConn{isn: s.seq}
	case s.conns[[2]netip.AddrPort{from, to}] != nil:
		s.conns[[2]netip.AddrPort{from, to}].sent += uint32(len(payload))
	}
	if c := s.conns[[2]netip.AddrPort{to, from}]; c != nil && flags&packet.ACK != 0 {
		p.TCP.Ack = c.isn + 1 + c.sent
	}
	s.tr.Handle(p)
}

func (s *sim) udp(src netip.Addr, sport uint16, dst netip.Addr, dport uint16, ttl uint8, payload string) {
	s.tr.Handle(&packet.Packet{Time: s.now, Src: src, Dst: dst, TTL: ttl, Proto: packet.ProtoUDP, SrcPort: sport, DstPort: dport, Payload: []byte(payload)})
}

func (s *sim) icmp(src, dst netip.Addr, typ, code uint8, id, seq uint16, inner *packet.Inner, payload []byte) {
	s.tr.Handle(&packet.Packet{Time: s.now, Src: src, Dst: dst, TTL: 50, Proto: packet.ProtoICMP, ICMP: &packet.ICMP{Type: typ, Code: code, ID: id, Seq: seq, Inner: inner}, Payload: payload})
}

func (s *sim) final() *Report {
	s.t.Helper()
	s.tr.Flush()
	for i := len(s.reports) - 1; i >= 0; i-- {
		if s.reports[i].Final {
			return s.reports[i]
		}
	}
	s.t.Fatalf("no final report; got %d reports", len(s.reports))
	return nil
}

func portOf(r *Report, port uint16, proto string) *PortResult {
	for _, tg := range r.Targets {
		for i := range tg.Ports {
			if tg.Ports[i].Port == port && tg.Ports[i].Proto == proto {
				return &tg.Ports[i]
			}
		}
	}
	return nil
}

// top1000 approximates nmap's default list: non-contiguous, 1000 entries.
func top1000() []uint16 {
	var ports []uint16
	for p := uint16(1); len(ports) < 999; p++ {
		if p == 1000 {
			continue
		}
		ports = append(ports, p)
	}
	return append(ports, 8080)
}

func TestSYNScanWithVersionDetection(t *testing.T) {
	s := newSim(t, true)
	const ap = 41000
	open := map[uint16]bool{22: true, 80: true, 443: true}

	s.icmp(attacker, host, 8, 0, 7, 0, nil, nil)
	s.tcp(attacker, ap, host, 443, packet.SYN, 1024, 44, nmapSynOpts, "")
	s.tcp(attacker, ap, host, 80, packet.ACK, 1024, 51, nil, "")
	s.icmp(attacker, host, 13, 0, 8, 0, nil, nil)
	s.step(time.Millisecond)
	s.icmp(host, attacker, 0, 0, 7, 0, nil, nil)
	s.tcp(host, 443, attacker, ap, packet.SYN|packet.ACK, 64240, 64, linuxSynOpts, "")
	s.tcp(host, 80, attacker, ap, packet.RST, 0, 64, nil, "")
	s.icmp(host, attacker, 14, 0, 8, 0, nil, nil)
	s.step(30 * time.Millisecond)
	s.tcp(attacker, ap, host, 443, packet.RST, 0, 54, nil, "")

	for i, port := range top1000() {
		s.step(200 * time.Microsecond)
		ttl := uint8(37 + i%23 - 10)
		s.tcp(attacker, ap+1, host, port, packet.SYN, 1024, ttl, nmapSynOpts, "")
		switch {
		case open[port]:
			s.tcp(host, port, attacker, ap+1, packet.SYN|packet.ACK, 64240, 64, linuxSynOpts, "")
			s.step(30 * time.Millisecond)
			s.tcp(attacker, ap+1, host, port, packet.RST, 0, 54, nil, "")
		case port == 8080:
		default:
			s.tcp(host, port, attacker, ap+1, packet.RST|packet.ACK, 0, 64, nil, "")
		}
	}

	s.step(time.Second)
	s.tr.Tick(s.now)
	s.tcp(attacker, 50001, host, 22, packet.SYN, 64240, 54, linuxSynOpts, "")
	s.tcp(host, 22, attacker, 50001, packet.SYN|packet.ACK, 65160, 64, linuxSynOpts, "")
	s.step(30 * time.Millisecond)
	s.tcp(attacker, 50001, host, 22, packet.ACK, 502, 54, nil, "")
	s.tcp(host, 22, attacker, 50001, packet.PSH|packet.ACK, 510, 64, nil, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
	s.step(40 * time.Millisecond)
	s.tcp(attacker, 50001, host, 22, packet.FIN|packet.ACK, 502, 54, nil, "")

	s.tcp(attacker, 50002, host, 80, packet.SYN, 64240, 54, linuxSynOpts, "")
	s.tcp(host, 80, attacker, 50002, packet.SYN|packet.ACK, 65160, 64, linuxSynOpts, "")
	s.step(30 * time.Millisecond)
	s.tcp(attacker, 50002, host, 80, packet.ACK, 502, 54, nil, "")
	s.tcp(attacker, 50002, host, 80, packet.PSH|packet.ACK, 502, 54, nil, "GET / HTTP/1.0\r\n\r\n")
	s.tcp(host, 80, attacker, 50002, packet.PSH|packet.ACK, 510, 64, nil, "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nContent-Length: 0\r\n\r\n")
	s.tcp(attacker, 50002, host, 80, packet.FIN|packet.ACK, 502, 54, nil, "")

	if len(s.reports) == 0 || s.reports[0].Final {
		t.Fatalf("expected an early alert before the final report")
	}
	r := s.final()
	if r.Tool != "nmap" {
		t.Errorf("tool = %q", r.Tool)
	}
	if len(r.Techniques) != 1 || r.Techniques[0].Flag != "-sS" {
		t.Fatalf("techniques = %+v", r.Techniques)
	}
	if !r.VersionScan {
		t.Error("version scan not detected")
	}
	if got := strings.Join(r.Discovery, ","); !strings.Contains(got, "-PE") || !strings.Contains(got, "-PP") || !strings.Contains(got, "-PA80") {
		t.Errorf("discovery = %v", r.Discovery)
	}
	if r.Command != "nmap -sS -sV 10.0.0.5" {
		t.Errorf("command = %q", r.Command)
	}
	if p := portOf(r, 22, "tcp"); p == nil || p.State != "open" || !strings.Contains(p.Version, "OpenSSH 9.6p1") {
		t.Errorf("22/tcp = %+v", p)
	}
	if p := portOf(r, 80, "tcp"); p == nil || p.Version != "nginx 1.24.0 (Ubuntu)" {
		t.Errorf("80/tcp = %+v", p)
	}
	if p := portOf(r, 443, "tcp"); p == nil || p.State != "open" {
		t.Errorf("443/tcp = %+v", p)
	}
	if p := portOf(r, 8080, "tcp"); p == nil || p.State != "filtered" || p.Reason != "no-response" {
		t.Errorf("8080/tcp = %+v", p)
	}
	if !r.Path.Randomized || r.Path.Hops != 10 || r.Path.InitialTTL != 64 {
		t.Errorf("path = %+v", r.Path)
	}
	out := r.Output
	for _, want := range []string{
		"Nmap scan report for 10.0.0.5",
		"Host is up (0.030s latency).",
		"Not shown: 996 closed tcp ports (reset)",
		"PORT     STATE    SERVICE REASON      VERSION",
		"22/tcp   open     ssh     syn-ack     OpenSSH 9.6p1 Ubuntu-3ubuntu13.5 (protocol 2.0)",
		"8080/tcp filtered http-proxy no-response",
		"Nmap done: 1 IP address (1 host up)",
	} {
		if !strings.Contains(out, want) && !strings.Contains(strings.Join(strings.Fields(out), " "), strings.Join(strings.Fields(want), " ")) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
}

func TestUDPScan(t *testing.T) {
	s := newSim(t, true)
	for port := uint16(1); port <= 40; port++ {
		s.step(time.Millisecond)
		s.udp(attacker, 53000, host, port, 45, "")
		if port == 7 {
			continue
		}
		s.icmp(host, attacker, 3, 3, 0, 0, &packet.Inner{Src: attacker, Dst: host, Proto: packet.ProtoUDP, SrcPort: 53000, DstPort: port}, nil)
	}
	s.udp(attacker, 53000, host, 53, 45, "\x00\x06\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03")
	s.udp(host, 53, attacker, 53000, 64, "\x00\x06\x81\x80")
	s.udp(attacker, 53000, host, 161, 45, "0)")
	r := s.final()
	if len(r.Techniques) != 1 || r.Techniques[0].Flag != "-sU" {
		t.Fatalf("techniques = %+v", r.Techniques)
	}
	if p := portOf(r, 53, "udp"); p == nil || p.State != "open" || p.Service != "domain" {
		t.Errorf("53/udp = %+v", p)
	}
	if p := portOf(r, 161, "udp"); p == nil || p.State != "open|filtered" {
		t.Errorf("161/udp = %+v", p)
	}
	if p := portOf(r, 7, "udp"); p == nil || p.State != "open|filtered" {
		t.Errorf("7/udp = %+v", p)
	}
	if !strings.Contains(r.Output, "Not shown: 39 closed udp ports (port-unreach)") {
		t.Errorf("output:\n%s", r.Output)
	}
}

func TestFINScan(t *testing.T) {
	s := newSim(t, true)
	for port := uint16(20); port < 60; port++ {
		s.step(time.Millisecond)
		s.tcp(attacker, 61000, host, port, packet.FIN, 1024, 48, nil, "")
		if port != 22 {
			s.tcp(host, port, attacker, 61000, packet.RST|packet.ACK, 0, 64, nil, "")
		}
	}
	r := s.final()
	if r.Techniques[0].Flag != "-sF" || r.Tool != "nmap" {
		t.Fatalf("techniques=%+v tool=%s", r.Techniques, r.Tool)
	}
	if p := portOf(r, 22, "tcp"); p == nil || p.State != "open|filtered" {
		t.Errorf("22/tcp = %+v", p)
	}
	if r.Path.ObservedTTL != 0 || strings.Contains(r.Command, "-Pn") {
		t.Errorf("nmap raw TTLs must not be used for distance: %+v, %q", r.Path, r.Command)
	}
	if !strings.Contains(r.Command, "-sF") || !strings.Contains(r.Command, "-p 20-59") {
		t.Errorf("command = %q", r.Command)
	}
}

func TestOSDetection(t *testing.T) {
	s := newSim(t, true)
	probe := func(flags uint8, win uint16, dport uint16, sport uint16, opts []packet.Option) {
		s.step(100 * time.Millisecond)
		s.tcp(attacker, sport, host, dport, flags, win, 50, opts, "")
		if dport == 22 && flags == packet.SYN {
			s.tcp(host, dport, attacker, sport, packet.SYN|packet.ACK, 64240, 64, nil, "")
		} else {
			s.tcp(host, dport, attacker, sport, packet.RST, 0, 64, nil, "")
		}
	}
	seq3 := append([]packet.Option{osOpts[3], {Kind: packet.OptNOP}}, osOpts[:3]...)
	for i, w := range []uint16{1, 63, 4, 4, 16, 512} {
		opts := osOpts
		if i == 2 {
			opts = seq3
		}
		probe(packet.SYN, w, 22, uint16(60000+i), opts)
	}
	s.icmp(attacker, host, 8, 9, 77, 295, nil, make([]byte, 120))
	s.icmp(host, attacker, 0, 0, 77, 295, nil, make([]byte, 120))
	probe(0, 128, 22, 60010, osOpts)
	probe(packet.SYN|packet.FIN|packet.URG|packet.PSH, 256, 22, 60011, osOpts)
	probe(packet.ACK, 1024, 22, 60012, osOpts)
	probe(packet.SYN, 31337, 1, 60013, osOpts)
	probe(packet.ACK, 32768, 1, 60014, osOpts)
	probe(packet.FIN|packet.PSH|packet.URG, 65535, 1, 60015, osOpts)
	s.udp(attacker, 60020, host, 1, 50, strings.Repeat("C", 300))
	s.icmp(host, attacker, 3, 3, 0, 0, &packet.Inner{Src: attacker, Dst: host, Proto: packet.ProtoUDP, SrcPort: 60020, DstPort: 1}, nil)
	r := s.final()
	if r.OSDetection == nil || len(r.OSDetection.Sent) != 14 || !r.OSDetection.Obtained() {
		t.Fatalf("os = %+v", r.OSDetection)
	}
	if !strings.Contains(r.Output, "the scanner likely identified this host's OS (Linux 6.8)") {
		t.Errorf("output:\n%s", r.Output)
	}
}

func TestConnectScan(t *testing.T) {
	s := newSim(t, true)
	for i, port := range []uint16{21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306} {
		sp := uint16(45000 + i)
		s.step(2 * time.Millisecond)
		s.tcp(attacker, sp, host, port, packet.SYN, 64240, 52, linuxSynOpts, "")
		if port == 22 || port == 443 {
			s.tcp(host, port, attacker, sp, packet.SYN|packet.ACK, 65160, 64, linuxSynOpts, "")
			s.tcp(attacker, sp, host, port, packet.ACK, 502, 52, nil, "")
			s.tcp(attacker, sp, host, port, packet.RST|packet.ACK, 502, 52, nil, "")
			continue
		}
		s.tcp(host, port, attacker, sp, packet.RST|packet.ACK, 0, 64, nil, "")
	}
	r := s.final()
	if r.Techniques[0].Flag != "-sT" || r.VersionScan {
		t.Fatalf("techniques=%+v version=%v", r.Techniques, r.VersionScan)
	}
	if p := portOf(r, 25, "tcp"); p == nil || p.Reason != "conn-refused" {
		t.Errorf("25/tcp = %+v", p)
	}
	if r.Path.Hops != 12 {
		t.Errorf("hops = %d", r.Path.Hops)
	}
}

func TestNSEAndRequests(t *testing.T) {
	s := newSim(t, true)
	for i, req := range []string{
		"GET /robots.txt HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)\r\n\r\n",
		"GET /nmaplowercheck1763541000 HTTP/1.1\r\nHost: x\r\n\r\n",
	} {
		sp := uint16(47000 + i)
		s.tcp(attacker, sp, host, 80, packet.SYN, 64240, 52, linuxSynOpts, "")
		s.tcp(host, 80, attacker, sp, packet.SYN|packet.ACK, 65160, 64, linuxSynOpts, "")
		s.tcp(attacker, sp, host, 80, packet.ACK, 502, 52, nil, "")
		s.tcp(attacker, sp, host, 80, packet.PSH|packet.ACK, 502, 52, nil, req)
	}
	s.step(2 * time.Second)
	s.tr.Tick(s.now)
	if len(s.reports) == 0 || s.reports[0].Final {
		t.Fatal("NSE traffic should alert")
	}
	r := s.final()
	if len(r.ScriptProbes) != 2 || len(r.Requests) != 2 || r.Requests[0] != "GET /robots.txt" {
		t.Errorf("scripts=%v requests=%v", r.ScriptProbes, r.Requests)
	}
}

func TestLegitTrafficIsQuiet(t *testing.T) {
	s := newSim(t, true)
	client := netip.MustParseAddr("203.0.113.9")
	for i := 0; i < 20; i++ {
		sp := uint16(52000 + i)
		s.step(time.Second)
		s.tcp(client, sp, host, 443, packet.SYN, 64240, 52, linuxSynOpts, "")
		s.tcp(host, 443, client, sp, packet.SYN|packet.ACK, 65160, 64, linuxSynOpts, "")
		s.tcp(client, sp, host, 443, packet.ACK, 502, 52, nil, "")
		s.tcp(client, sp, host, 443, packet.PSH|packet.ACK, 502, 52, nil, "\x16\x03\x01\x02\x00")
		s.tcp(host, 443, client, sp, packet.PSH|packet.ACK, 510, 64, nil, "\x16\x03\x03\x00\x7a")
	}
	server := netip.MustParseAddr("192.0.2.80")
	for i := 0; i < 30; i++ {
		s.tcp(server, 443, host, uint16(33000+i), packet.ACK, 501, 55, nil, "")
		s.tcp(host, uint16(33000+i), server, 443, packet.ACK, 501, 64, nil, "")
	}
	for i := 0; i < 15; i++ {
		s.udp(host, uint16(40000+i), server, 53, 64, "q")
		s.udp(server, 53, host, uint16(40000+i), 55, "a")
	}
	s.icmp(client, host, 8, 0, 1, 1, nil, make([]byte, 56))
	s.tr.Flush()
	if len(s.reports) != 0 {
		t.Fatalf("legit traffic produced %d reports: %s", len(s.reports), s.reports[0].Output)
	}
}

func TestSlowScanAccumulates(t *testing.T) {
	s := newSim(t, true)
	for i, port := range []uint16{21, 22, 23, 25, 80, 110, 143, 443, 445, 3389, 5900, 8080} {
		s.step(15 * time.Second)
		s.tcp(attacker, uint16(44000+i), host, port, packet.SYN, 64240, 52, linuxSynOpts, "")
		s.tcp(host, port, attacker, uint16(44000+i), packet.RST|packet.ACK, 0, 64, nil, "")
		s.tr.Tick(s.now)
	}
	r := s.final()
	if !strings.Contains(r.Command, "-T1") {
		t.Errorf("command = %q, timing = %q", r.Command, r.Timing)
	}
}

func TestOfflineWithoutLocalAddresses(t *testing.T) {
	s := newSim(t, false)
	for port := uint16(1); port <= 30; port++ {
		s.tcp(attacker, 41000, host, port, packet.SYN, 2048, 50, nmapSynOpts, "")
		s.tcp(host, port, attacker, 41000, packet.RST|packet.ACK, 0, 64, nil, "")
	}
	r := s.final()
	if r.Source != attacker || len(r.Targets) != 1 || r.Targets[0].Address != host {
		t.Fatalf("source=%v targets=%+v", r.Source, r.Targets)
	}
}

func TestDecoysAreLinked(t *testing.T) {
	s := newSim(t, true)
	decoy := netip.MustParseAddr("192.0.2.200")
	for port := uint16(1); port <= 20; port++ {
		for _, src := range []netip.Addr{decoy, attacker} {
			s.tcp(src, 41000, host, port, packet.SYN, 1024, 50, nmapSynOpts, "")
			s.tcp(host, port, src, 41000, packet.RST|packet.ACK, 0, 64, nil, "")
		}
	}
	s.tr.Flush()
	var finals int
	for _, r := range s.reports {
		if r.Final {
			finals++
			if len(r.Decoys) != 1 {
				t.Errorf("report for %s has decoys %v", r.Source, r.Decoys)
			}
		}
	}
	if finals != 2 {
		t.Fatalf("finals = %d", finals)
	}
}

func TestLatencyFormat(t *testing.T) {
	for d, want := range map[time.Duration]string{
		470 * time.Microsecond:  "0.00047s",
		31 * time.Millisecond:   "0.031s",
		1200 * time.Millisecond: "1.2s",
	} {
		if got := latency(d); got != want {
			t.Errorf("latency(%v) = %s, want %s", d, got, want)
		}
	}
}

// forge sends what an attacker who spoofs src can: a SYN, then an ACK with
// data that guesses this host's sequence number wrong.
func (s *sim) forge(src netip.Addr, sport, port uint16, req string) {
	s.tcp(src, sport, host, port, packet.SYN, 64240, 52, linuxSynOpts, "")
	s.tcp(host, port, src, sport, packet.SYN|packet.ACK, 65160, 64, linuxSynOpts, "")
	s.seq++
	s.tr.Handle(&packet.Packet{
		Time: s.now, Src: src, Dst: host, TTL: 52, Proto: packet.ProtoTCP, SrcPort: sport, DstPort: port,
		TCP:     &packet.TCP{Flags: packet.PSH | packet.ACK, Seq: s.seq, Ack: 12345, Window: 502},
		Payload: []byte(req),
	})
}

// Without the SYN-ACK a forged source cannot acknowledge it: its data is not
// held or inspected, and its report says no handshake proved the address.
func TestForgedFlowsHoldNoData(t *testing.T) {
	const nse = "GET /robots.txt HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)\r\n\r\n"
	s := newSim(t, true)
	for i := range 12 {
		s.forge(attacker, uint16(47000+i), uint16(8000+i), nse)
	}
	for _, f := range s.tr.tcp {
		if len(f.client) > 0 || f.established {
			t.Fatalf("forged flow %v holds %d bytes, established %v", f.key, len(f.client), f.established)
		}
	}
	r := s.final()
	if r.Handshake || len(r.ScriptProbes) > 0 || len(r.Requests) > 0 {
		t.Errorf("handshake=%v scripts=%v requests=%v", r.Handshake, r.ScriptProbes, r.Requests)
	}

	s = newSim(t, true)
	for i := range 12 {
		s.connect(attacker, uint16(47000+i), uint16(8000+i), nse)
	}
	if r := s.final(); !r.Handshake || len(r.ScriptProbes) == 0 {
		t.Errorf("real connections: handshake=%v scripts=%v", r.Handshake, r.ScriptProbes)
	}
}

func TestBufferedFlowDataIsBounded(t *testing.T) {
	s := newSim(t, true)
	s.tr.cfg.MaxBuffered = 8 << 10
	chunk := strings.Repeat("x", 600)
	for i := range 40 {
		src := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
		s.connect(src, 40000, 80, chunk+chunk)
		s.tcp(host, 80, src, 40000, packet.PSH|packet.ACK, 510, 64, nil, chunk)
	}
	if s.tr.buffered > 8<<10 {
		t.Fatalf("%d bytes buffered", s.tr.buffered)
	}
	held := 0
	for _, f := range s.tr.tcp {
		held += len(f.client) + len(f.server)
	}
	if held > 8<<10 || held == 0 {
		t.Fatalf("flows hold %d bytes", held)
	}
	s.step(time.Hour)
	s.tr.Tick(s.now)
	if s.tr.buffered != 0 {
		t.Errorf("%d bytes counted after the flows expired", s.tr.buffered)
	}
}
