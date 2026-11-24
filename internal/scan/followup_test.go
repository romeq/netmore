package scan

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/packet"
)

func (s *sim) watchObs() *[]Observation {
	var got []Observation
	s.tr.OnFollowup(func(obs []Observation) { got = append(got, obs...) })
	return &got
}

// connect opens a TCP connection from src to port on host, sends req (if
// any) and closes it.
func (s *sim) connect(src netip.Addr, sport, port uint16, req string) {
	s.tcp(src, sport, host, port, packet.SYN, 64240, 52, linuxSynOpts, "")
	s.tcp(host, port, src, sport, packet.SYN|packet.ACK, 65160, 64, linuxSynOpts, "")
	s.tcp(src, sport, host, port, packet.ACK, 502, 52, nil, "")
	if req != "" {
		s.tcp(src, sport, host, port, packet.PSH|packet.ACK, 502, 52, nil, req)
	}
	s.tcp(src, sport, host, port, packet.FIN|packet.ACK, 502, 52, nil, "")
}

func (s *sim) followTraffic(src netip.Addr) {
	s.connect(src, 51000, 80, "GET /wp-login.php HTTP/1.1\r\nHost: x\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
	s.connect(src, 51001, 443, "")
	s.tcp(src, 51002, host, 22, packet.SYN, 64240, 52, linuxSynOpts, "")
	s.tcp(src, 51003, host, 25, packet.SYN, 64240, 52, linuxSynOpts, "")
	s.tcp(host, 25, src, 51003, packet.RST|packet.ACK, 0, 64, nil, "")
	s.udp(src, 51004, host, 161, 52, "0\x26\x02\x01\x01public")
	s.udp(host, 161, src, 51004, 64, "0\x30\x02\x01\x01public")
}

func obsByKind(obs []Observation) map[ObsKind]Observation {
	m := map[ObsKind]Observation{}
	for _, o := range obs {
		m[o.Kind] = o
	}
	return m
}

func TestFollowupAfterScan(t *testing.T) {
	s := newSim(t, true)
	for i, port := range []uint16{21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306} {
		sp := uint16(45000 + i)
		s.step(2 * time.Millisecond)
		s.tcp(attacker, sp, host, port, packet.SYN, 64240, 52, linuxSynOpts, "")
		s.tcp(host, port, attacker, sp, packet.RST|packet.ACK, 0, 64, nil, "")
	}
	s.final()
	reports := len(s.reports)
	got := s.watchObs()
	s.tr.Watch(attacker)
	s.step(time.Minute)
	s.followTraffic(attacker)
	s.step(6 * time.Second)
	s.tr.Tick(s.now)
	if len(*got) != 5 {
		t.Fatalf("observations: %+v", *got)
	}
	m := obsByKind(*got)
	if o := m[ObsData]; o.Port != 80 || o.Proto != "tcp" || o.Count != 1 || len(o.Samples) != 1 || o.Samples[0] != "GET /wp-login.php HTTP/1.1 (Host: x; UA: Mozilla/5.0)" {
		t.Errorf("data = %+v", o)
	}
	if o := m[ObsConnect]; o.Port != 443 {
		t.Errorf("connect = %+v", o)
	}
	if o := m[ObsNoReply]; o.Port != 22 {
		t.Errorf("no reply = %+v", o)
	}
	if o := m[ObsRefused]; o.Port != 25 {
		t.Errorf("refused = %+v", o)
	}
	if o := m[ObsUDP]; o.Port != 161 || o.Proto != "udp" || len(o.Samples) != 1 {
		t.Errorf("udp = %+v", o)
	}
	for _, o := range *got {
		if o.Source != attacker {
			t.Errorf("source %s", o.Source)
		}
	}
	if len(s.reports) != reports {
		t.Errorf("follow-up traffic produced a scan report")
	}
}

func TestUnwatchedAddressIsIgnored(t *testing.T) {
	s := newSim(t, true)
	got := s.watchObs()
	s.tr.Watch(attacker)
	other := netip.MustParseAddr("203.0.113.77")
	s.followTraffic(other)
	s.step(6 * time.Second)
	s.tr.Tick(s.now)
	s.tr.Flush()
	if len(*got) != 0 {
		t.Fatalf("observations for an unwatched address: %+v", *got)
	}
}

func TestNoFollowupDuringRunningScan(t *testing.T) {
	s := newSim(t, true)
	got := s.watchObs()
	s.tr.Watch(attacker)
	for i, port := range []uint16{21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306} {
		sp := uint16(46000 + i)
		s.step(2 * time.Millisecond)
		s.tcp(attacker, sp, host, port, packet.SYN, 64240, 52, linuxSynOpts, "")
		s.tcp(host, port, attacker, sp, packet.RST|packet.ACK, 0, 64, nil, "")
	}
	s.step(6 * time.Second)
	s.tr.Tick(s.now)
	if len(s.reports) == 0 {
		t.Fatal("the probes should be a scan")
	}
	s.tr.Flush()
	if len(*got) != 0 {
		t.Fatalf("scan probes reported as follow-ups: %+v", *got)
	}
}

func TestLongConnectionYieldsOneObservation(t *testing.T) {
	s := newSim(t, true)
	got := s.watchObs()
	s.tr.Watch(attacker)
	s.tcp(attacker, 52000, host, 22, packet.SYN, 64240, 52, linuxSynOpts, "")
	s.tcp(host, 22, attacker, 52000, packet.SYN|packet.ACK, 65160, 64, linuxSynOpts, "")
	s.tcp(attacker, 52000, host, 22, packet.ACK, 502, 52, nil, "")
	s.tcp(host, 22, attacker, 52000, packet.PSH|packet.ACK, 510, 64, nil, "SSH-2.0-OpenSSH_9.7\r\n")
	s.tcp(attacker, 52000, host, 22, packet.PSH|packet.ACK, 502, 52, nil, "SSH-2.0-libssh_0.9.6\r\n")
	key := flowKey{netip.AddrPortFrom(attacker, 52000), netip.AddrPortFrom(host, 22)}
	chunk := strings.Repeat("x", 1000)
	for i := range 200 {
		s.step(200 * time.Millisecond)
		s.tcp(attacker, 52000, host, 22, packet.PSH|packet.ACK, 502, 52, nil, chunk)
		if f := s.tr.fflows[key]; f != nil && len(f.client) > 512 {
			t.Fatalf("client buffer grew to %d bytes", len(f.client))
		}
		if i%5 == 0 {
			s.tr.Tick(s.now)
		}
	}
	s.tr.Flush()
	if len(*got) != 1 || (*got)[0].Kind != ObsSSH || (*got)[0].Count != 1 || len((*got)[0].Samples) != 1 || (*got)[0].Samples[0] != "SSH-2.0-libssh_0.9.6" {
		t.Fatalf("observations: %+v", *got)
	}
}

func TestDescribeTLS(t *testing.T) {
	// ClientHello with SNI example.org.
	name := "example.org"
	ext := []byte{0x00, 0x00, 0, byte(len(name) + 5), 0, byte(len(name) + 3), 0x00, 0, byte(len(name))}
	ext = append(ext, name...)
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)                // session id
	body = append(body, 0, 2, 0x13, 0x01) // cipher suites
	body = append(body, 1, 0)             // compression
	body = append(body, 0, byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x01, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	if got := describe(rec); got != "TLS ClientHello SNI example.org" {
		t.Errorf("describe = %q", got)
	}
	if got := describe(rec[:20]); got != "TLS ClientHello" {
		t.Errorf("truncated describe = %q", got)
	}
	if got := describe([]byte("\x00\x01binary\xff")); got != "..binary." {
		t.Errorf("binary describe = %q", got)
	}
}

// A watched address can be forged too: data on a connection whose handshake
// never completed is not the address coming back.
func TestForgedFollowupIsNoData(t *testing.T) {
	s := newSim(t, true)
	got := s.watchObs()
	s.tr.Watch(attacker)
	s.forge(attacker, 52000, 80, "GET /wp-login.php HTTP/1.1\r\nHost: x\r\n\r\n")
	s.tr.Flush()
	for _, o := range *got {
		if o.Kind == ObsData || len(o.Samples) > 0 {
			t.Fatalf("forged connection observed as %+v", o)
		}
	}
	s.connect(attacker, 52001, 80, "GET /wp-login.php HTTP/1.1\r\nHost: x\r\n\r\n")
	s.tr.Flush()
	if obsByKind(*got)[ObsData].Count != 1 {
		t.Errorf("real connection not observed as data: %+v", *got)
	}
}
