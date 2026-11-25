package scan

import (
	"bytes"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/packet"
)

// ObsKind is what one connection from a watched address amounted to. The
// values equal the event.EntryKind names.
type ObsKind string

const (
	ObsData       ObsKind = "data"
	ObsConnect    ObsKind = "connect"
	ObsRefused    ObsKind = "refused"
	ObsSSH        ObsKind = "ssh_connection"
	ObsUDP        ObsKind = "udp"
	ObsUDPNoReply ObsKind = "udp_no_reply"
	ObsNoReply    ObsKind = "no_reply"
)

// Observation aggregates the finished connections of one watched address
// per kind and port.
type Observation struct {
	Source  netip.Addr `json:"source"`
	Kind    ObsKind    `json:"kind"`
	Proto   string     `json:"proto"`
	Port    uint16     `json:"port"`
	First   time.Time  `json:"first"`
	Last    time.Time  `json:"last"`
	Count   int        `json:"count"`
	Samples []string   `json:"samples,omitempty"`
}

const (
	maxFollowFlows   = 100000
	maxFollowData    = 512
	maxFollowSamples = 10
	followNoReply    = 3 * time.Second
	followMaxAge     = 30 * time.Second
	followClosed     = time.Second
	followFlush      = 5 * time.Second
)

type fflow struct {
	remote     netip.Addr
	udp        bool
	port       uint16
	start      time.Time
	last       time.Time
	closedAt   time.Time
	answered   bool
	refused    bool
	serverSeen bool
	ssh        bool
	client     []byte
	// As in flow: this host's SYN-ACK sequence number and the bytes it sent
	// after it, and whether the remote end acknowledged them.
	isn, sent   uint32
	established bool
}

type obsKey struct {
	src   netip.Addr
	kind  ObsKind
	proto string
	port  uint16
}

// Watch starts observing what a remotely scanning address does next.
func (t *Tracker) Watch(a netip.Addr) {
	if t.watch == nil {
		t.watch = map[netip.Addr]struct{}{}
	}
	t.watch[a.Unmap()] = struct{}{}
}

func (t *Tracker) Unwatch(a netip.Addr) { delete(t.watch, a.Unmap()) }

// OnFollowup sets the callback that receives aggregated observations of
// watched addresses, from Tick (every few seconds) and Flush.
func (t *Tracker) OnFollowup(fn func([]Observation)) { t.onFollowup = fn }

func (t *Tracker) watched(a netip.Addr) bool {
	_, ok := t.watch[a.Unmap()]
	return ok
}

// scanning reports whether a has a running scan session; its packets belong
// to that scan, not to follow-ups.
func (t *Tracker) scanning(a netip.Addr) bool {
	s := t.sessions[t.cfg.Group.Key(a)]
	return s != nil && s.alerted && !s.done
}

func (t *Tracker) follow(p *packet.Packet) {
	var remote netip.Addr
	inbound := false
	switch {
	case t.watched(p.Src) && t.isTarget(p.Dst):
		remote, inbound = p.Src, true
	case t.watched(p.Dst) && (t.isLocal == nil || t.isLocal(p.Src)):
		remote = p.Dst
	default:
		return
	}
	if (t.skip != nil && t.skip(remote)) || t.scanning(remote) {
		return
	}
	switch p.Proto {
	case packet.ProtoTCP:
		if p.TCP != nil {
			t.followTCP(p, remote, inbound)
		}
	case packet.ProtoUDP:
		t.followUDP(p, remote, inbound)
	}
}

func (t *Tracker) newFollow(k flowKey, f *fflow) bool {
	if len(t.fflows) >= maxFollowFlows {
		return false
	}
	if t.fflows == nil {
		t.fflows = map[flowKey]*fflow{}
	}
	t.fflows[k] = f
	return true
}

func (f *fflow) addClient(b []byte) {
	if n := maxFollowData - len(f.client); n > 0 && len(b) > 0 {
		f.client = append(f.client, b[:min(n, len(b))]...)
	}
}

func (t *Tracker) followTCP(p *packet.Packet, remote netip.Addr, inbound bool) {
	fl := p.TCP.Flags
	if inbound {
		k := flowKey{netip.AddrPortFrom(p.Src, p.SrcPort), netip.AddrPortFrom(p.Dst, p.DstPort)}
		f := t.fflows[k]
		synOnly := fl&(packet.SYN|packet.ACK|packet.RST|packet.FIN) == packet.SYN
		if f != nil && synOnly && !f.closedAt.IsZero() {
			t.finishFollow(k, f)
			f = nil
		}
		if f == nil {
			if synOnly {
				t.newFollow(k, &fflow{remote: remote, port: p.DstPort, start: p.Time, last: p.Time})
			}
			return
		}
		f.last = p.Time
		if fl&packet.ACK != 0 && f.answered && p.TCP.Ack-(f.isn+1) <= f.sent {
			f.established = true
		}
		// Data from a source that never completed the handshake may come
		// from anyone, so it does not count as the address coming back.
		if f.established {
			f.addClient(p.Payload)
		}
		if fl&(packet.FIN|packet.RST) != 0 && f.closedAt.IsZero() {
			f.closedAt = p.Time
		}
		return
	}
	k := flowKey{netip.AddrPortFrom(p.Dst, p.DstPort), netip.AddrPortFrom(p.Src, p.SrcPort)}
	f := t.fflows[k]
	if f == nil {
		return
	}
	f.last = p.Time
	switch {
	case fl&packet.SYN != 0 && fl&packet.ACK != 0:
		f.answered = true
		f.isn = p.TCP.Seq
	case fl&packet.RST != 0:
		if !f.answered {
			f.refused = true
		}
	}
	if fl&(packet.FIN|packet.RST) != 0 && f.closedAt.IsZero() {
		f.closedAt = p.Time
	}
	if len(p.Payload) > 0 && f.answered {
		f.sent += uint32(len(p.Payload))
		f.established = true
	}
	if len(p.Payload) > 0 && !f.serverSeen {
		f.serverSeen = true
		f.ssh = bytes.HasPrefix(p.Payload, []byte("SSH-"))
	}
}

func (t *Tracker) followUDP(p *packet.Packet, remote netip.Addr, inbound bool) {
	if inbound {
		k := flowKey{netip.AddrPortFrom(p.Src, p.SrcPort), netip.AddrPortFrom(p.Dst, p.DstPort)}
		if f := t.fflows[k]; f != nil {
			f.last = p.Time
			return
		}
		f := &fflow{remote: remote, udp: true, port: p.DstPort, start: p.Time, last: p.Time}
		f.addClient(p.Payload)
		t.newFollow(k, f)
		return
	}
	k := flowKey{netip.AddrPortFrom(p.Dst, p.DstPort), netip.AddrPortFrom(p.Src, p.SrcPort)}
	if f := t.fflows[k]; f != nil {
		f.last = p.Time
		f.answered = true
	}
}

// followDone reports whether a follow-up flow has said all it will.
func (t *Tracker) followDone(f *fflow) bool {
	age := t.now.Sub(f.start)
	switch {
	case f.udp:
		return age >= followNoReply
	case !f.answered && !f.refused && age >= followNoReply:
		return true
	case !f.closedAt.IsZero() && t.now.Sub(f.closedAt) >= followClosed:
		return true
	}
	return age >= followMaxAge
}

func (t *Tracker) finishFollow(k flowKey, f *fflow) {
	delete(t.fflows, k)
	if !t.watched(f.remote) || t.scanning(f.remote) {
		return
	}
	proto := "tcp"
	var kind ObsKind
	sample := ""
	switch {
	case f.udp:
		proto = "udp"
		kind = ObsUDPNoReply
		if f.answered {
			kind = ObsUDP
			sample = describe(f.client)
		}
	case f.refused:
		kind = ObsRefused
	case !f.answered:
		kind = ObsNoReply
	case f.ssh:
		kind = ObsSSH
		if bytes.HasPrefix(f.client, []byte("SSH-")) {
			sample = printable(firstLine(f.client), 80)
		}
	case len(f.client) > 0:
		kind = ObsData
		sample = describe(f.client)
	default:
		kind = ObsConnect
	}
	ok := obsKey{f.remote, kind, proto, f.port}
	if t.fagg == nil {
		t.fagg = map[obsKey]*Observation{}
	}
	o := t.fagg[ok]
	if o == nil {
		o = &Observation{Source: f.remote, Kind: kind, Proto: proto, Port: f.port, First: f.start, Last: f.last}
		t.fagg[ok] = o
	}
	o.Count++
	if f.start.Before(o.First) {
		o.First = f.start
	}
	if f.last.After(o.Last) {
		o.Last = f.last
	}
	if sample != "" && len(o.Samples) < maxFollowSamples && !slices.Contains(o.Samples, sample) {
		o.Samples = append(o.Samples, sample)
	}
}

// followTick finishes follow-up flows that are done and hands the aggregated
// observations over every followFlush (or at once with all set).
func (t *Tracker) followTick(all bool) {
	for k, f := range t.fflows {
		if all || t.followDone(f) {
			t.finishFollow(k, f)
		}
	}
	if len(t.fagg) == 0 || (!all && t.now.Sub(t.lastFollowFlush) < followFlush) {
		return
	}
	t.lastFollowFlush = t.now
	out := make([]Observation, 0, len(t.fagg))
	for _, o := range t.fagg {
		out = append(out, *o)
	}
	t.fagg = nil
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Source != b.Source {
			return a.Source.Less(b.Source)
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Kind < b.Kind
	})
	if t.onFollowup != nil {
		t.onFollowup(out)
	}
}

// describe summarises what a client sent first: an HTTP request line with
// Host and User-Agent, a TLS ClientHello with its server name, or the first
// bytes made printable.
func describe(b []byte) string {
	if httpRequestLine(b) != "" {
		s := printable(firstLine(b), 120)
		var extra []string
		for _, h := range []struct{ name, label string }{{"host", "Host"}, {"user-agent", "UA"}} {
			if v := httpHeader(b, h.name); v != "" {
				extra = append(extra, h.label+": "+v)
			}
		}
		if len(extra) > 0 {
			s += " (" + strings.Join(extra, "; ") + ")"
		}
		return s
	}
	if len(b) >= 6 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01 {
		if sni := clientHelloSNI(b); sni != "" {
			return "TLS ClientHello SNI " + printable([]byte(sni), 80)
		}
		return "TLS ClientHello"
	}
	return printable(b, 48)
}

func httpHeader(b []byte, name string) string {
	lines := strings.Split(string(b), "\n")
	for _, l := range lines[1:] {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			break
		}
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return printable([]byte(strings.TrimSpace(v)), 80)
		}
	}
	return ""
}

// clientHelloSNI returns the server name of a TLS ClientHello record, or "".
func clientHelloSNI(b []byte) string {
	p := b[5:] // handshake
	if len(p) < 4 || p[0] != 0x01 {
		return ""
	}
	p = p[4:]
	skip := func(n int) bool {
		if len(p) < n {
			return false
		}
		p = p[n:]
		return true
	}
	u16 := func() (int, bool) {
		if len(p) < 2 {
			return 0, false
		}
		v := int(p[0])<<8 | int(p[1])
		p = p[2:]
		return v, true
	}
	if !skip(2 + 32) { // version, random
		return ""
	}
	if len(p) < 1 || !skip(1+int(p[0])) { // session id
		return ""
	}
	n, ok := u16() // cipher suites
	if !ok || !skip(n) {
		return ""
	}
	if len(p) < 1 || !skip(1+int(p[0])) { // compression methods
		return ""
	}
	total, ok := u16()
	if !ok {
		return ""
	}
	if total < len(p) {
		p = p[:total]
	}
	for len(p) >= 4 {
		typ, _ := u16()
		l, _ := u16()
		if len(p) < l {
			return ""
		}
		data := p[:l]
		p = p[l:]
		if typ != 0 || len(data) < 5 || data[2] != 0 {
			continue
		}
		nl := int(data[3])<<8 | int(data[4])
		if len(data) < 5+nl {
			return ""
		}
		return string(data[5 : 5+nl])
	}
	return ""
}
