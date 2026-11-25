package scan

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/packet"
)

type Technique uint8

const (
	TechSYN Technique = iota + 1
	TechConnect
	TechFIN
	TechNULL
	TechXmas
	TechMaimon
	TechACK
	TechCustom
	TechUDP
	TechIPProto
)

var techInfo = map[Technique][2]string{
	TechSYN:     {"TCP SYN scan", "-sS"},
	TechConnect: {"TCP connect scan", "-sT"},
	TechFIN:     {"TCP FIN scan", "-sF"},
	TechNULL:    {"TCP NULL scan", "-sN"},
	TechXmas:    {"TCP Xmas scan", "-sX"},
	TechMaimon:  {"TCP Maimon scan", "-sM"},
	TechACK:     {"TCP ACK/Window scan", "-sA"},
	TechCustom:  {"TCP custom-flags scan", "--scanflags"},
	TechUDP:     {"UDP scan", "-sU"},
	TechIPProto: {"IP protocol scan", "-sO"},
}

var techOrder = []Technique{TechSYN, TechConnect, TechFIN, TechNULL, TechXmas, TechMaimon, TechACK, TechCustom, TechUDP, TechIPProto}

func (t Technique) Name() string { return techInfo[t][0] }
func (t Technique) Flag() string { return techInfo[t][1] }

type Response uint8

const (
	RespNone Response = iota
	RespSynAck
	RespRST
	RespUDP
	RespProto
	RespPortUnreach
	RespProtoUnreach
	RespUnreach
)

const protoIP uint8 = 255

const (
	sigNmapSYN     = "nmap-syn"
	sigNmapBare    = "nmap-bare"
	sigZmap        = "zmap"
	sigRawSYN      = "raw-syn"
	sigEmptyPing   = "empty-ping"
	sigUDPEmpty    = "udp-empty"
	sigVersionBind = "version-bind"
)

const (
	discEcho = "ICMP echo (-PE)"
	discTS   = "ICMP timestamp (-PP)"
	discMask = "ICMP netmask (-PM)"
	discSYN  = "TCP SYN to 443 (-PS443)"
	discACK  = "TCP ACK to 80 (-PA80)"
	maxTimes = 4096
	maxOrder = 64
	maxNotes = 40
)

type portKey struct {
	proto uint8
	port  uint16
}

type recKey struct {
	portKey
	tech Technique
}

type record struct {
	tech         Technique
	key          portKey
	flags        uint8
	probes       int
	flows        int
	first, last  time.Time
	resp         Response
	reason       string
	window       uint16
	needsConfirm bool
	// os marks a record only OS-detection-shaped probes went to; see
	// Tracker.osProbe.
	os bool
}

func (r *record) respond(resp Response, reason string, window uint16) {
	r.resp = resp
	r.reason = reason
	r.window = window
}

func (r *record) state() (string, string) {
	tech := r.tech
	if tech == TechCustom {
		if r.flags&packet.SYN != 0 {
			tech = TechSYN
		} else {
			tech = TechFIN
		}
	}
	switch tech {
	case TechSYN, TechConnect:
		switch r.resp {
		case RespSynAck:
			return "open", "syn-ack"
		case RespRST:
			if tech == TechConnect {
				return "closed", "conn-refused"
			}
			return "closed", "reset"
		case RespNone:
			return "filtered", "no-response"
		}
		return "filtered", r.reason
	case TechACK:
		switch r.resp {
		case RespRST:
			return "unfiltered", "reset"
		case RespNone:
			return "filtered", "no-response"
		}
		return "filtered", r.reason
	case TechFIN, TechNULL, TechXmas, TechMaimon:
		switch r.resp {
		case RespRST:
			return "closed", "reset"
		case RespSynAck:
			return "open", "syn-ack"
		case RespNone:
			return "open|filtered", "no-response"
		}
		return "filtered", r.reason
	case TechUDP:
		switch r.resp {
		case RespUDP:
			return "open", "udp-response"
		case RespPortUnreach:
			return "closed", "port-unreach"
		case RespNone:
			return "open|filtered", "no-response"
		}
		return "filtered", r.reason
	case TechIPProto:
		switch r.resp {
		case RespProto:
			return "open", "proto-response"
		case RespPortUnreach:
			return "open", "port-unreach"
		case RespProtoUnreach:
			return "closed", "proto-unreach"
		case RespNone:
			return "open|filtered", "no-response"
		}
		return "filtered", r.reason
	}
	return "unknown", ""
}

type target struct {
	addr     netip.Addr
	recs     map[recKey]*record
	ports    map[portKey]int
	services map[portKey]Service
	up       bool
	rtts     []time.Duration
	// The ports and probes of OS-detection-shaped probes, until they reach
	// more ports than OS detection uses: then osScan is set.
	osPorts map[portKey]struct{}
	osNames map[string]int
	osScan  bool
}

func (tg *target) rtt(d time.Duration) {
	if d > 0 && d < 30*time.Second && len(tg.rtts) < 128 {
		tg.rtts = append(tg.rtts, d)
	}
}

// osOnly reports whether rec stays out of the report: only OS detection's
// probes went to it.
func (tg *target) osOnly(rec *record) bool { return rec.os && !tg.osScan }

func (tg *target) service(k portKey, svc Service) {
	if svc.score() > tg.services[k].score() {
		tg.services[k] = svc
	}
}

type osProbe struct {
	sent     int
	answered bool
}

type discovery struct {
	first    time.Time
	count    int
	answered bool
}

type distinctKey struct {
	addr netip.Addr
	portKey
}

type Session struct {
	id  string
	src netip.Addr // the first address
	// key stands for the session's source group in Tracker.sessions; net is
	// the group, and addrs the addresses in it that sent probes.
	key         netip.Addr
	net         netip.Prefix
	addrs       []netip.Addr
	moreAddrs   bool
	mac         string
	first, last time.Time
	targets     map[netip.Addr]*target
	order       []portKey
	probeTimes  []time.Time
	probes      int
	fragmented  int // probes that arrived as IP fragments
	distinct    map[distinctKey]struct{}
	sigs        map[string]int
	os          map[string]*osProbe
	version     map[string]int
	scripts     map[string]int
	requests    []string
	idents      []string
	rawTTL      map[uint8]int
	stackTTL    map[uint8]int
	discovery   map[string]*discovery
	followups   int
	halfOpen    int
	handshakes  int // connections whose initiator acknowledged this host's SYN-ACK
	traceroute  int
	records     int  // targets and records charged to the tracker's budget
	capped      bool // the budget ran out: some probes have no port record
	alerted     bool
	alertSent   bool
	alertDue    time.Time
	done        bool
}

func newSession(src netip.Addr, mac string, at time.Time) *Session {
	return &Session{
		id:        fmt.Sprintf("%s-%d", strings.NewReplacer(":", "_", ".", "_").Replace(src.String()), at.UnixMilli()),
		src:       src,
		key:       src,
		net:       netip.PrefixFrom(src, src.BitLen()),
		addrs:     []netip.Addr{src},
		mac:       mac,
		first:     at,
		last:      at,
		targets:   map[netip.Addr]*target{},
		distinct:  map[distinctKey]struct{}{},
		sigs:      map[string]int{},
		os:        map[string]*osProbe{},
		version:   map[string]int{},
		scripts:   map[string]int{},
		rawTTL:    map[uint8]int{},
		stackTTL:  map[uint8]int{},
		discovery: map[string]*discovery{},
	}
}

// maxSourceAddrs bounds the addresses of its group a session lists.
const maxSourceAddrs = 16

// saw notes that a, in s's group, sent a probe.
func (s *Session) saw(a netip.Addr) {
	if a == s.addrs[len(s.addrs)-1] || s.moreAddrs {
		return
	}
	if slices.Contains(s.addrs, a) {
		return
	}
	if len(s.addrs) == maxSourceAddrs {
		s.moreAddrs = true
		return
	}
	s.addrs = append(s.addrs, a)
}

func (s *Session) touch(t time.Time) {
	if t.After(s.last) {
		s.last = t
	}
}

func (s *Session) target(addr netip.Addr) *target {
	tg := s.targets[addr]
	if tg == nil {
		tg = &target{addr: addr, recs: map[recKey]*record{}, ports: map[portKey]int{}, services: map[portKey]Service{}}
		s.targets[addr] = tg
	}
	return tg
}

func (s *Session) record(tg *target, k recKey, at time.Time) *record {
	rec := tg.recs[k]
	if rec == nil {
		rec = &record{tech: k.tech, key: k.portKey, first: at, last: at, needsConfirm: true}
		tg.recs[k] = rec
		tg.ports[k.portKey]++
		if len(s.order) < maxOrder {
			s.order = append(s.order, k.portKey)
		}
	}
	rec.flows++
	return rec
}

// dropRecord removes rec and reports whether it was still held.
func (s *Session) dropRecord(tg *target, rec *record) bool {
	k := recKey{rec.key, rec.tech}
	if tg.recs[k] != rec {
		return false
	}
	delete(tg.recs, k)
	if tg.ports[rec.key]--; tg.ports[rec.key] <= 0 {
		delete(tg.ports, rec.key)
	}
	return true
}

func (s *Session) confirm(tg *target, rec *record) {
	if !rec.needsConfirm {
		return
	}
	rec.needsConfirm = false
	s.distinct[distinctKey{tg.addr, rec.key}] = struct{}{}
}

func (s *Session) countProbe(p *packet.Packet, raw bool) {
	s.probes++
	if p.Fragmented {
		s.fragmented++
	}
	if len(s.probeTimes) < maxTimes {
		s.probeTimes = append(s.probeTimes, p.Time)
	}
	if raw {
		s.rawTTL[p.TTL]++
	} else {
		s.stackTTL[p.TTL]++
	}
}

func (s *Session) osSent(name string) {
	o := s.os[name]
	if o == nil {
		o = &osProbe{}
		s.os[name] = o
	}
	o.sent++
}

func (s *Session) osAnswered(name string) {
	if o := s.os[name]; o != nil {
		o.answered = true
	}
}

func (s *Session) discover(label string, at time.Time) *discovery {
	d := s.discovery[label]
	if d == nil {
		d = &discovery{first: at}
		s.discovery[label] = d
	}
	d.count++
	return d
}

func (s *Session) note(list *[]string, v string) {
	if v == "" || len(*list) >= maxNotes {
		return
	}
	for _, x := range *list {
		if x == v {
			return
		}
	}
	*list = append(*list, v)
}

func (s *Session) strongVersionProbe() bool {
	weak := 0
	for name := range s.version {
		switch name {
		case "FourOhFourRequest", "SIPOptions", "TerminalServerCookie", "X11Probe", "RPCCheck", "LPDString":
			return true
		case "NULL", "GenericLines":
		default:
			weak++
		}
	}
	return weak >= 2
}

func (s *Session) sortedTargets() []*target {
	out := make([]*target, 0, len(s.targets))
	for _, tg := range s.targets {
		out = append(out, tg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].addr.Less(out[j].addr) })
	return out
}
