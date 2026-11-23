package scan

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/romeq/netmore/internal/capture"
	"github.com/romeq/netmore/internal/packet"
)

// checkBounds fails when the tracker holds more than its limits allow or
// its record budget no longer matches what live sessions hold.
func checkBounds(t *testing.T, tr *Tracker) {
	t.Helper()
	if n := tr.Flows() + len(tr.icmp); n > tr.cfg.MaxFlows {
		t.Fatalf("%d flows and ICMP probes, limit %d", n, tr.cfg.MaxFlows)
	}
	if len(tr.sessions) > tr.cfg.MaxSessions {
		t.Fatalf("%d sessions, limit %d", len(tr.sessions), tr.cfg.MaxSessions)
	}
	if len(tr.recent) > maxRecent {
		t.Fatalf("%d recent sessions", len(tr.recent))
	}
	held := 0
	for _, s := range tr.sessions {
		n := len(s.targets)
		for _, tg := range s.targets {
			n += len(tg.recs)
		}
		if n != s.records || s.records > maxSessionRecords {
			t.Fatalf("session %s holds %d targets and records, charged %d", s.src, n, s.records)
		}
		held += s.records
	}
	if held != tr.records || tr.records > tr.cfg.MaxRecords {
		t.Fatalf("sessions hold %d, tracker charged %d, limit %d", held, tr.records, tr.cfg.MaxRecords)
	}
}

func spoofed(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)})
}

// Each source can be spoofed, so no stream of packets may grow the
// tracker's state past its limits.
func TestTrackerStateIsBoundedUnderFlood(t *testing.T) {
	isLocal := func(a netip.Addr) bool { return a == host }
	tr := NewTracker(Config{MaxFlows: 100, MaxRecords: 1000, MaxSessions: 500}, isLocal, nil, nil)
	at := t0
	for i := range 20000 {
		at = at.Add(time.Millisecond)
		tr.Handle(&packet.Packet{Time: at, Src: attacker, Dst: host, Proto: packet.ProtoICMP,
			ICMP: &packet.ICMP{Type: 8, ID: uint16(i >> 16), Seq: uint16(i)}})
	}
	checkBounds(t, tr)
	for i := range 5000 {
		at = at.Add(time.Millisecond)
		tr.Handle(&packet.Packet{Time: at, Src: spoofed(i), Dst: host, Proto: uint8(3 + i%200)})
		// Spoofed as this host, to anywhere: counts as outbound.
		tr.Handle(&packet.Packet{Time: at, Src: host, Dst: spoofed(i), Proto: uint8(3 + i%200)})
	}
	checkBounds(t, tr)
	for port := range 20000 {
		at = at.Add(time.Millisecond)
		tr.Handle(&packet.Packet{Time: at, Src: attacker, Dst: host, Proto: packet.ProtoTCP, SrcPort: uint16(port), DstPort: uint16(port),
			TCP: &packet.TCP{Flags: packet.SYN, Window: 1024, Options: nmapSynOpts}})
		tr.Handle(&packet.Packet{Time: at, Src: attacker, Dst: host, Proto: packet.ProtoUDP, SrcPort: 1, DstPort: uint16(port)})
	}
	checkBounds(t, tr)
	// Its session may start late, once an eviction makes room.
	if s := tr.sessions[attacker]; s == nil || !s.capped || s.probes < 30000 {
		t.Fatalf("attacker session exists=%v", s != nil)
	}
	tr.Flush()
	checkBounds(t, tr)
	// Sessions that never qualified hold the budget; a new scanner still
	// gets port records, by reclaiming theirs.
	late := netip.MustParseAddr("198.51.100.99")
	for port := range 12 {
		at = at.Add(2 * time.Second)
		tr.Handle(&packet.Packet{Time: at, Src: late, Dst: host, Proto: packet.ProtoTCP, SrcPort: 1, DstPort: uint16(port),
			TCP: &packet.TCP{Flags: packet.SYN, Window: 1024, Options: nmapSynOpts}})
	}
	checkBounds(t, tr)
	if s := tr.sessions[late]; s == nil || !s.alerted || len(s.distinct) < 3 {
		t.Fatalf("late scanner exists=%v", s != nil)
	}
}

// Alerted sessions can hold the whole budget too; the largest is then
// reported early to make room.
func TestBudgetReclaimsFromLargestScan(t *testing.T) {
	isLocal := func(a netip.Addr) bool { return a == host }
	var finals []*Report
	tr := NewTracker(Config{MaxRecords: 200}, isLocal, nil, func(r *Report) {
		if r.Final {
			finals = append(finals, r)
		}
	})
	at := t0
	syn := func(src netip.Addr, port int) {
		tr.Handle(&packet.Packet{Time: at, Src: src, Dst: host, Proto: packet.ProtoTCP, SrcPort: 1, DstPort: uint16(port),
			TCP: &packet.TCP{Flags: packet.SYN, Window: 1024, Options: nmapSynOpts}})
	}
	for port := range 300 {
		syn(attacker, port)
	}
	at = at.Add(2 * time.Second)
	late := netip.MustParseAddr("198.51.100.99")
	for port := range 5 {
		syn(late, port)
	}
	checkBounds(t, tr)
	if len(finals) != 1 || finals[0].Source != attacker || tr.sessions[late] == nil || !tr.sessions[late].alerted {
		t.Fatalf("finals %d, late scanner exists=%v", len(finals), tr.sessions[late] != nil)
	}
}

// A host whose local_addresses is a whole prefix must not keep a target for
// every address a source probes in it.
func TestTargetsPerSourceAreBounded(t *testing.T) {
	net64 := netip.MustParsePrefix("2001:db8:1:2::/64")
	tr := NewTracker(Config{MaxRecords: 300}, net64.Contains, nil, nil)
	src := netip.MustParseAddr("2001:db8:bad::1")
	for i := range 5000 {
		var a [16]byte
		copy(a[:8], net64.Addr().AsSlice())
		binary.BigEndian.PutUint64(a[8:], uint64(i))
		tr.Handle(&packet.Packet{Time: t0, Src: src, Dst: netip.AddrFrom16(a), Proto: packet.ProtoICMPv6, ICMP: &packet.ICMP{Type: 128, Seq: uint16(i)}})
	}
	checkBounds(t, tr)
	if n := len(tr.sessions[src].targets); n > 300 {
		t.Fatalf("%d targets", n)
	}
}

func TestDecoyReportsAreBounded(t *testing.T) {
	isLocal := func(a netip.Addr) bool { return a == host }
	var finals, most int
	tr := NewTracker(Config{}, isLocal, nil, func(r *Report) {
		if r.Final {
			finals++
			most = max(most, len(r.Decoys))
		}
	})
	const sources = 3000
	for i := range sources {
		for port := 1; port <= 12; port++ {
			tr.Handle(&packet.Packet{Time: t0, Src: spoofed(i), Dst: host, Proto: packet.ProtoTCP, SrcPort: 40000, DstPort: uint16(port),
				TCP: &packet.TCP{Flags: packet.SYN, Window: 1024, Options: nmapSynOpts}})
		}
	}
	start := time.Now()
	tr.Tick(t0.Add(2 * time.Minute))
	if finals != sources || most == 0 || most > maxDecoys {
		t.Fatalf("%d reports, at most %d decoys each", finals, most)
	}
	// Unbounded, this took seconds and grew with the square of the sources.
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("finalizing %d sessions took %v", sources, d)
	}
	checkBounds(t, tr)
}

// FuzzTracker drives the tracker with fuzzed packets, either as raw frames
// through the decoder or as decoded packets with small value ranges so that
// flows, sessions and replies collide often, and checks its limits after
// every packet.
func FuzzTracker(f *testing.F) {
	f.Add([]byte{0, 0, 1, 6, 0, 22, 2, 4, 0, 64, 1, 0, 1, 1, 0, 0, 1, 1, 6, 0, 22, 18, 4, 0, 64, 1, 0, 1})
	f.Add([]byte{1, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0, 198, 51, 100, 23, 10, 0, 0, 5, 8, 0, 0, 0, 0, 1, 0, 1})
	addrs := []netip.Addr{host, attacker, netip.MustParseAddr("198.51.100.24"), netip.MustParseAddr("2001:db8::5"), netip.MustParseAddr("2001:db8::23")}
	isLocal := func(a netip.Addr) bool { return a == host || a == addrs[3] }
	opts := [][]packet.Option{nil, nmapSynOpts, linuxSynOpts, osOpts}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		tr := NewTracker(Config{MaxFlows: 16, MaxSessions: 4, MaxRecords: 32, SessionIdle: time.Second, AlertDelay: time.Millisecond},
			isLocal, nil, func(r *Report) { _ = Render(r) })
		at := t0
		if data[0]&1 == 1 {
			// Frames of up to 255 bytes, each prefixed by its length.
			dec := capture.NewDecoder(layers.LinkTypeRaw, 256)
			for b := data[1:]; len(b) > 0; {
				n := min(int(b[0]), len(b)-1)
				if p, ok := dec.Decode(b[1:1+n], at); ok {
					tr.Handle(p)
				}
				b = b[1+n:]
				at = at.Add(300 * time.Millisecond)
				tr.Tick(at)
				checkBounds(t, tr)
			}
			tr.Flush()
			checkBounds(t, tr)
			return
		}
		for b := data[1:]; len(b) >= 14; b = b[14:] {
			src, dst := addrs[int(b[0])%len(addrs)], addrs[int(b[1])%len(addrs)]
			if src.Is4() != dst.Is4() {
				continue
			}
			p := &packet.Packet{Time: at, Src: src, Dst: dst, Proto: b[2], SrcPort: uint16(b[3] % 4), DstPort: uint16(b[4]),
				TTL: b[8], IPID: binary.BigEndian.Uint16(b[10:12])}
			switch b[2] % 4 {
			case 0:
				p.Proto = packet.ProtoTCP
				p.TCP = &packet.TCP{Flags: b[5], Seq: uint32(b[9] % 3), Window: binary.BigEndian.Uint16(b[6:8]), Options: opts[int(b[12])%len(opts)]}
			case 1:
				p.Proto = packet.ProtoUDP
			case 2:
				p.Proto = packet.ProtoICMP
				if src.Is6() {
					p.Proto = packet.ProtoICMPv6
				}
				p.ICMP = &packet.ICMP{Type: b[5] % 20, Code: b[6] % 14, ID: uint16(b[7] % 3), Seq: uint16(b[9] % 3)}
				if b[13]&1 == 1 {
					p.ICMP.Inner = &packet.Inner{Src: dst, Dst: src, Proto: b[12] % 20, SrcPort: p.DstPort, DstPort: uint16(b[3] % 4)}
				}
			}
			if n := int(b[13] >> 1); n > 0 {
				p.Payload = make([]byte, n)
				for i := range p.Payload {
					p.Payload[i] = b[(i+5)%14]
				}
			}
			tr.Handle(p)
			at = at.Add(time.Duration(b[9]) * 10 * time.Millisecond)
			if b[12]&0x80 != 0 {
				tr.Tick(at)
			}
			checkBounds(t, tr)
		}
		tr.Flush()
		checkBounds(t, tr)
	})
}
