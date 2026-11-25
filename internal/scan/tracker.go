package scan

import (
	"bytes"
	"net/netip"
	"sort"
	"time"

	"github.com/romeq/netmore/internal/netgroup"
	"github.com/romeq/netmore/internal/packet"
)

type Config struct {
	// MinPorts is how many distinct ports a source must probe before plain
	// connection attempts count as a scan.
	MinPorts int
	// MinPortsSignature applies instead when probes carry a scanner
	// fingerprint (nmap raw SYN, ZMap, option-less SYN).
	MinPortsSignature int
	SessionIdle       time.Duration
	SessionMax        time.Duration
	// DormantTTL keeps sub-threshold activity per source so slow (-T0/-T1)
	// scans still accumulate into one session.
	DormantTTL  time.Duration
	FlowIdle    time.Duration
	MaxSessions int
	// MaxFlows caps the TCP, UDP and IP-protocol flows and ICMP probes held.
	MaxFlows int
	// MaxRecords caps the targets and port records all sessions hold; one
	// session holds at most maxSessionRecords. Sources can be spoofed, so
	// without a cap a flood of probes would exhaust memory.
	MaxRecords int
	// MaxBuffered caps the client and server bytes all TCP flows hold for
	// inspection, at most maxFlowData each.
	MaxBuffered int
	// AlertDelay holds the early alert briefly so the host's replies to the
	// probes that triggered it are included.
	AlertDelay time.Duration
	// LocalOS is shown as what an OS-detection scan would have learned.
	LocalOS string
	// Group decides which sources share a session (an IPv6 /64); the zero
	// value gives each address its own.
	Group netgroup.Grouper
}

func DefaultConfig() Config {
	return Config{
		MinPorts:          10,
		MinPortsSignature: 3,
		SessionIdle:       90 * time.Second,
		SessionMax:        time.Hour,
		DormantTTL:        6 * time.Hour,
		FlowIdle:          5 * time.Minute,
		MaxSessions:       100000,
		MaxFlows:          500000,
		MaxRecords:        1 << 20,
		MaxBuffered:       64 << 20,
		AlertDelay:        time.Second,
	}
}

type flowKind uint8

const (
	flowPassive flowKind = iota
	flowProbe
	flowFollowup
	flowOS
)

type flowKey struct{ a, b netip.AddrPort }

type protoKey struct {
	a, b  netip.Addr
	proto uint8
}

type flow struct {
	key       flowKey
	kind      flowKind
	sess      *Session
	tg        *target
	rec       *record
	osName    string
	flags     uint8
	seq       uint32
	probes    int
	start     time.Time
	last      time.Time
	synAckAt  time.Time
	gotSynAck bool
	clientAck bool
	// isn is this host's initial sequence number from its SYN-ACK, and sent
	// the payload bytes it sent after it. An initiator that acknowledges
	// them received the SYN-ACK, so its address is real (established).
	isn         uint32
	sent        uint32
	established bool
	stray       bool
	closed      bool
	closedAt    time.Time
	client      []byte
	server      []byte
	matched     uint64
	inspected   bool
}

const maxFlowData = 1024

// buffer appends b to a flow's client or server bytes within maxFlowData and
// the tracker's MaxBuffered. gcFlows recounts what the flows hold.
func (t *Tracker) buffer(dst *[]byte, b []byte) {
	if n := min(maxFlowData-len(*dst), len(b), t.cfg.MaxBuffered-t.buffered); n > 0 {
		*dst = append(*dst, b[:n]...)
		t.buffered += n
	}
}

// acknowledges reports whether p, from f's initiator, acknowledges this
// host's SYN-ACK or data after it.
func (f *flow) acknowledges(p *packet.Packet) bool {
	return p.TCP.Flags&packet.ACK != 0 && f.gotSynAck && p.TCP.Ack-(f.isn+1) <= f.sent
}

func (t *Tracker) establish(f *flow) {
	if !f.established {
		f.established = true
		f.sess.handshakes++
	}
}

type icmpKey struct {
	a, b    netip.Addr
	kind    packet.ICMPKind
	id, seq uint16
}

type icmpProbe struct {
	sess  *Session
	tg    *target
	os    string
	label string
	at    time.Time
}

// Tracker reconstructs scans from a packet stream. It keeps per-source
// sessions, matches every probe with what this host answered, and calls emit
// once when a source first qualifies as a scanner (Final=false) and again
// with the full reconstruction when the session ends (Final=true).
//
// Tracker is not safe for concurrent use.
type Tracker struct {
	cfg      Config
	isLocal  func(netip.Addr) bool
	skip     func(netip.Addr) bool
	emit     func(*Report)
	sessions map[netip.Addr]*Session
	tcp      map[flowKey]*flow
	udp      map[flowKey]*flow
	other    map[protoKey]*flow
	icmp     map[icmpKey]*icmpProbe
	recent   []*Session
	records  int // targets and records held by live sessions
	buffered int // flow bytes held, an overestimate between gcFlows
	now      time.Time
	lastGC   time.Time
	// When a full table last forced a flow collection or an eviction; they
	// walk every entry, so a flood must not trigger them per packet.
	fullGC, fullEvict time.Time

	// Follow-up observation of addresses that scanned the host earlier.
	watch           map[netip.Addr]struct{}
	fflows          map[flowKey]*fflow
	fagg            map[obsKey]*Observation
	onFollowup      func([]Observation)
	lastFollowFlush time.Time
}

const (
	maxSessionRecords = 1 << 18 // a full -p- SYN and UDP scan of two addresses
	maxRecent         = 1024    // finished sessions kept for decoy matching
	maxDecoyChecks    = 1024    // live sessions compared per decoy search
	maxDecoys         = 32
)

// NewTracker creates a tracker. isLocal reports which addresses belong to the
// monitored host; nil means unknown, in which case any destination can be a
// target (offline analysis). skip excludes sources entirely.
func NewTracker(cfg Config, isLocal, skip func(netip.Addr) bool, emit func(*Report)) *Tracker {
	d := DefaultConfig()
	if cfg.MinPorts <= 0 {
		cfg.MinPorts = d.MinPorts
	}
	if cfg.MinPortsSignature <= 0 {
		cfg.MinPortsSignature = d.MinPortsSignature
	}
	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = d.SessionIdle
	}
	if cfg.SessionMax <= 0 {
		cfg.SessionMax = d.SessionMax
	}
	if cfg.DormantTTL <= 0 {
		cfg.DormantTTL = d.DormantTTL
	}
	if cfg.FlowIdle <= 0 {
		cfg.FlowIdle = d.FlowIdle
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = d.MaxSessions
	}
	if cfg.MaxFlows <= 0 {
		cfg.MaxFlows = d.MaxFlows
	}
	if cfg.MaxRecords <= 0 {
		cfg.MaxRecords = d.MaxRecords
	}
	if cfg.MaxBuffered <= 0 {
		cfg.MaxBuffered = d.MaxBuffered
	}
	if cfg.AlertDelay <= 0 {
		cfg.AlertDelay = d.AlertDelay
	}
	return &Tracker{
		cfg:      cfg,
		isLocal:  isLocal,
		skip:     skip,
		emit:     emit,
		sessions: map[netip.Addr]*Session{},
		tcp:      map[flowKey]*flow{},
		udp:      map[flowKey]*flow{},
		other:    map[protoKey]*flow{},
		icmp:     map[icmpKey]*icmpProbe{},
	}
}

func (t *Tracker) Sessions() int { return len(t.sessions) }
func (t *Tracker) Flows() int    { return len(t.tcp) + len(t.udp) + len(t.other) }

func (t *Tracker) isTarget(a netip.Addr) bool { return t.isLocal == nil || t.isLocal(a) }

func (t *Tracker) outbound(p *packet.Packet) bool {
	return t.isLocal != nil && t.isLocal(p.Src) && !t.isLocal(p.Dst)
}

func (t *Tracker) Handle(p *packet.Packet) {
	if p.Time.After(t.now) {
		t.now = p.Time
	}
	if len(t.watch) > 0 {
		t.follow(p)
	}
	switch p.Proto {
	case packet.ProtoTCP:
		if p.TCP != nil {
			t.handleTCP(p)
		}
	case packet.ProtoUDP:
		t.handleUDP(p)
	case packet.ProtoICMP, packet.ProtoICMPv6:
		if p.ICMP != nil {
			t.handleICMP(p)
		}
	case 0:
	default:
		t.handleOther(p)
	}
}

func (t *Tracker) session(p *packet.Packet) *Session {
	if t.skip != nil && t.skip(p.Src) {
		return nil
	}
	key := t.cfg.Group.Key(p.Src)
	if s := t.sessions[key]; s != nil {
		if s.mac == "" {
			s.mac = p.SrcMAC
		}
		s.saw(p.Src)
		return s
	}
	if len(t.sessions) >= t.cfg.MaxSessions {
		if !t.now.Before(t.fullEvict.Add(time.Second)) {
			t.fullEvict = t.now
			t.makeRoom()
		}
		if len(t.sessions) >= t.cfg.MaxSessions {
			return nil
		}
	}
	s := newSession(p.Src, p.SrcMAC, p.Time)
	s.key, s.net = key, t.cfg.Group.Of(p.Src)
	t.sessions[key] = s
	return s
}

// evict drops the least recently active tenth of sessions that never
// qualified as scans, except keep.
func (t *Tracker) evict(keep *Session) {
	var idle []*Session
	for _, s := range t.sessions {
		if !s.alerted && s != keep {
			idle = append(idle, s)
		}
	}
	sort.Slice(idle, func(i, j int) bool { return idle[i].last.Before(idle[j].last) })
	for _, s := range idle[:len(idle)/10+min(1, len(idle))] {
		t.drop(s)
	}
}

// maxEarlyReports bounds the scans one makeRoom reports, since each report
// is built while packets wait.
const maxEarlyReports = 1000

// makeRoom frees a tenth of the full session table. Sessions that never
// qualified go first, without a report. When they are too few, the least
// recently active scans are reported early: otherwise sources that each
// look like a scan, which can be spoofed, would keep every later scanner
// out.
func (t *Tracker) makeRoom() {
	want := len(t.sessions)/10 + 1
	var idle, scans []*Session
	for _, s := range t.sessions {
		if s.alerted {
			scans = append(scans, s)
		} else {
			idle = append(idle, s)
		}
	}
	byLast := func(l []*Session) {
		sort.Slice(l, func(i, j int) bool { return l[i].last.Before(l[j].last) })
	}
	byLast(idle)
	n := min(want, len(idle))
	for _, s := range idle[:n] {
		t.drop(s)
	}
	if n = min(want-n, len(scans), maxEarlyReports); n > 0 {
		byLast(scans)
		for _, s := range scans[:n] {
			t.finalize(s)
		}
	}
}

// drop ends s without a report and returns its records to the budget.
func (t *Tracker) drop(s *Session) {
	s.done = true
	delete(t.sessions, s.key)
	t.records -= s.records
	s.records = 0
}

// charge takes one target or record from s's and the tracker's budget.
func (t *Tracker) charge(s *Session) bool {
	if s.records < maxSessionRecords && t.records >= t.cfg.MaxRecords && !t.now.Before(t.fullEvict.Add(time.Second)) {
		t.fullEvict = t.now
		t.reclaim(s)
	}
	if s.records >= maxSessionRecords || t.records >= t.cfg.MaxRecords {
		s.capped = true
		return false
	}
	s.records++
	t.records++
	return true
}

// reclaim frees budget for s, which a flood of spoofed sources could
// otherwise keep from ever qualifying: first from sessions that never
// qualified, then by reporting the largest other scan early.
func (t *Tracker) reclaim(s *Session) {
	t.evict(s)
	if t.records < t.cfg.MaxRecords {
		return
	}
	var big *Session
	for _, o := range t.sessions {
		if o != s && o.alerted && (big == nil || o.records > big.records) {
			big = o
		}
	}
	if big != nil {
		t.finalize(big)
	}
}

// target returns s's state for addr, or nil once the budget is spent.
func (t *Tracker) target(s *Session, addr netip.Addr) *target {
	if tg := s.targets[addr]; tg != nil {
		return tg
	}
	if !t.charge(s) {
		return nil
	}
	return s.target(addr)
}

// record returns the record for k, or nil once the budget is spent.
func (t *Tracker) record(s *Session, tg *target, k recKey, at time.Time) *record {
	if tg.recs[k] == nil && !t.charge(s) {
		return nil
	}
	return s.record(tg, k, at)
}

// room reports whether another flow or ICMP probe fits under MaxFlows.
func (t *Tracker) room() bool {
	if t.Flows()+len(t.icmp) < t.cfg.MaxFlows {
		return true
	}
	if !t.now.Before(t.fullGC.Add(time.Second)) {
		t.fullGC = t.now
		t.gcFlows()
	}
	return t.Flows()+len(t.icmp) < t.cfg.MaxFlows
}

func (t *Tracker) put(m map[flowKey]*flow, f *flow) {
	if t.room() {
		m[f.key] = f
	}
}

func (t *Tracker) qualifies(s *Session) bool {
	n := len(s.distinct)
	if n >= t.cfg.MinPorts {
		return true
	}
	if s.sigs[sigNmapSYN]+s.sigs[sigNmapBare]+s.sigs[sigZmap]+s.sigs[sigRawSYN] > 0 && n >= t.cfg.MinPortsSignature {
		return true
	}
	if len(s.os) >= 2 || len(s.scripts) > 0 || s.strongVersionProbe() {
		return true
	}
	return s.discovery[discTS] != nil || s.discovery[discMask] != nil
}

func (t *Tracker) maybeAlert(s *Session) {
	if s.alerted || !t.qualifies(s) {
		return
	}
	s.alerted = true
	s.alertDue = t.now.Add(t.cfg.AlertDelay)
}

func (t *Tracker) sendAlert(s *Session) {
	s.alertSent = true
	if t.emit != nil {
		t.emit(t.build(s, false))
	}
}

func classifyTCP(p *packet.Packet) (tech Technique, confirmed bool, sig string, raw bool) {
	tc := p.TCP
	fl := tc.Flags &^ (packet.ECE | packet.CWR)
	bare := ""
	if isNmapBareProbe(tc) {
		bare = sigNmapBare
	}
	// Data with an ACK is also what a connection the capture joined late
	// sends: unless nmap built it, only the host's answer confirms a probe.
	data := len(p.Payload) > 0 && fl&packet.ACK != 0
	switch {
	case fl&(packet.SYN|packet.ACK|packet.FIN|packet.RST) == packet.SYN:
		switch {
		case p.IPID == zmapIPID && !tc.StackOptions():
			return TechSYN, true, sigZmap, true
		case isNmapSYN(tc):
			return TechSYN, true, sigNmapSYN, true
		case len(tc.Options) == 0:
			return TechSYN, true, sigRawSYN, true
		case !tc.StackOptions():
			return TechSYN, true, "", true
		}
		return TechConnect, true, "", false
	case fl == 0:
		return TechNULL, true, bare, true
	case fl == packet.FIN:
		return TechFIN, true, bare, true
	case fl == packet.FIN|packet.PSH|packet.URG:
		return TechXmas, true, bare, true
	case fl == packet.FIN|packet.ACK:
		return TechMaimon, bare != "", bare, true
	case fl == packet.ACK:
		return TechACK, bare != "", bare, true
	}
	return TechCustom, !data || bare != "", "", true
}

func (t *Tracker) handleTCP(p *packet.Packet) {
	src := netip.AddrPortFrom(p.Src, p.SrcPort)
	dst := netip.AddrPortFrom(p.Dst, p.DstPort)
	if f := t.tcp[flowKey{src, dst}]; f != nil {
		t.tcpInitiator(f, p)
		return
	}
	if f := t.tcp[flowKey{dst, src}]; f != nil {
		t.tcpResponder(f, p)
		return
	}
	t.tcpNew(p, flowKey{src, dst})
}

func (t *Tracker) tcpNew(p *packet.Packet, k flowKey) {
	fl := p.TCP.Flags
	if fl&packet.RST != 0 {
		return
	}
	// A SYN-ACK without a SYN answers one the capture missed, or one forged
	// with this host's address (backscatter); only a scanner's counts.
	if fl&(packet.SYN|packet.ACK) == packet.SYN|packet.ACK && !isRawSYNACK(p.TCP) {
		return
	}
	if t.outbound(p) {
		t.put(t.tcp, &flow{key: k, kind: flowPassive, start: p.Time, last: p.Time})
		return
	}
	if !t.isTarget(p.Dst) {
		return
	}
	s := t.session(p)
	if s == nil {
		return
	}
	s.touch(p.Time)
	tg := t.target(s, p.Dst)
	if tg == nil {
		s.countProbe(p, !p.TCP.StackOptions())
		return
	}
	f := &flow{key: k, sess: s, tg: tg, start: p.Time, last: p.Time, seq: p.TCP.Seq, flags: fl}
	tech, confirmed, sig, raw := classifyTCP(p)
	pk := portKey{packet.ProtoTCP, p.DstPort}

	if name := osProbeTCP(p); name != "" && !tg.osScan {
		s.countProbe(p, true)
		if rec := t.osProbe(f, name, recKey{pk, tech}, confirmed); rec != nil && tech == TechCustom {
			rec.flags = fl
		}
		t.put(t.tcp, f)
		t.maybeAlert(s)
		return
	}

	if sig != "" {
		s.sigs[sig]++
	}
	if tech == TechConnect && tg.ports[pk] > 0 {
		// A new OS-stack connection to a port that was already probed is
		// service interrogation (-sV, NSE, or a manual banner grab).
		f.kind = flowFollowup
		s.followups++
		s.stackTTL[p.TTL]++
		t.put(t.tcp, f)
		return
	}
	rec := t.record(s, tg, recKey{pk, tech}, p.Time)
	if rec == nil {
		s.countProbe(p, raw)
		t.maybeAlert(s)
		return
	}
	rec.os = false
	rec.probes++
	rec.last = p.Time
	if tech == TechCustom {
		rec.flags = fl
	}
	if confirmed {
		s.confirm(tg, rec)
	}
	s.countProbe(p, raw)
	f.kind = flowProbe
	f.rec = rec
	f.probes = 1
	f.stray = tech != TechSYN && tech != TechConnect
	t.put(t.tcp, f)
	t.maybeAlert(s)
}

func (t *Tracker) tcpInitiator(f *flow, p *packet.Packet) {
	f.last = p.Time
	fl := p.TCP.Flags
	if f.kind == flowPassive {
		if fl&(packet.ACK|packet.RST) == 0 {
			// Every segment of a connection after its SYN carries an ACK,
			// so this is a new probe on the same ports.
			t.restart(f, p)
			return
		}
		if fl&(packet.RST|packet.FIN) != 0 && !f.closed {
			f.closed, f.closedAt = true, p.Time
		}
		return
	}
	s := f.sess
	synOnly := fl&(packet.SYN|packet.ACK|packet.RST|packet.FIN) == packet.SYN
	sameSYN := f.flags&(packet.SYN|packet.ACK|packet.RST|packet.FIN) == packet.SYN && p.TCP.Seq == f.seq
	if s.done || (synOnly && (f.closed || !sameSYN || f.clientAck)) {
		t.restart(f, p)
		return
	}
	s.touch(p.Time)
	if synOnly {
		switch f.kind {
		case flowProbe:
			f.rec.probes++
			f.probes++
			f.rec.last = p.Time
			s.countProbe(p, !p.TCP.StackOptions())
		case flowOS:
			t.osSent(f)
			if f.rec != nil {
				f.rec.probes++
				f.probes++
				f.rec.last = p.Time
			}
		}
		return
	}
	if f.stray && !f.gotSynAck {
		tech, confirmed, sig, raw := classifyTCP(p)
		if tech != f.rec.tech || tech == TechCustom && fl != f.flags {
			t.restart(f, p)
			return
		}
		// The probe again, or more of a connection the capture joined late:
		// the host's answer tells them apart.
		f.rec.probes++
		f.probes++
		f.rec.last = p.Time
		if sig != "" {
			s.sigs[sig]++
		}
		if confirmed {
			s.confirm(f.tg, f.rec)
		}
		s.countProbe(p, raw)
		return
	}
	if fl&packet.RST != 0 {
		if f.gotSynAck && !f.clientAck {
			s.halfOpen++
			s.stackTTL[p.TTL]++
			f.tg.rtt(p.Time.Sub(f.synAckAt))
		}
		t.clientClosed(f, p)
		return
	}
	if fl&packet.ACK != 0 && f.gotSynAck && !f.clientAck {
		f.clientAck = true
		s.stackTTL[p.TTL]++
		f.tg.rtt(p.Time.Sub(f.synAckAt))
	}
	if f.acknowledges(p) {
		t.establish(f)
	}
	// A forged source cannot complete the handshake, so whatever it sends
	// after its SYN is not held.
	if len(p.Payload) > 0 && f.established {
		t.buffer(&f.client, p.Payload)
		t.inspectClient(f)
	}
	if fl&packet.FIN != 0 {
		t.clientClosed(f, p)
	}
}

// restart replaces f with a flow for p, a new probe on the same ports. A
// record nothing confirmed goes with f: only f's packets stood for it.
func (t *Tracker) restart(f *flow, p *packet.Packet) {
	if f.kind == flowProbe && !f.sess.done && f.rec.needsConfirm {
		t.unprobe(f)
	}
	delete(t.tcp, f.key)
	t.tcpNew(p, f.key)
}

func (t *Tracker) clientClosed(f *flow, p *packet.Packet) {
	if f.closed {
		return
	}
	f.closed, f.closedAt = true, p.Time
	if f.kind == flowFollowup && f.clientAck && len(f.client) == 0 && len(f.server) > 0 {
		f.sess.version["NULL"]++
	}
}

func (t *Tracker) tcpResponder(f *flow, p *packet.Packet) {
	f.last = p.Time
	fl := p.TCP.Flags
	if f.kind == flowPassive {
		if fl&(packet.RST|packet.FIN) != 0 && !f.closed {
			f.closed, f.closedAt = true, p.Time
		}
		return
	}
	s := f.sess
	if s.done {
		return
	}
	f.tg.up = true
	if f.kind == flowOS {
		switch {
		case fl&packet.SYN != 0 && fl&packet.ACK != 0:
			t.osResponse(f, RespSynAck, "syn-ack", p.TCP.Window)
		case fl&packet.RST != 0:
			if f.rec == nil || f.rec.resp != RespSynAck {
				t.osResponse(f, RespRST, "reset", p.TCP.Window)
			}
		case f.flags&packet.SYN == 0:
			// The host treated the probe as part of a live connection.
			t.unprobe(f)
		default:
			t.osResponse(f, RespNone, "", 0)
		}
		return
	}
	switch {
	case fl&packet.SYN != 0 && fl&packet.ACK != 0:
		f.gotSynAck = true
		f.synAckAt = p.Time
		f.isn = p.TCP.Seq
		if f.kind == flowProbe {
			f.rec.respond(RespSynAck, "syn-ack", p.TCP.Window)
			s.confirm(f.tg, f.rec)
		}
	case fl&packet.RST != 0:
		if f.kind == flowProbe && !f.gotSynAck {
			f.rec.respond(RespRST, "reset", p.TCP.Window)
			s.confirm(f.tg, f.rec)
		}
		if !f.closed {
			f.closed, f.closedAt = true, p.Time
		}
	default:
		if f.stray && !f.gotSynAck {
			// The host treated the "probe" as part of a live connection.
			t.unprobe(f)
			return
		}
		if len(p.Payload) > 0 && f.gotSynAck {
			// The kernel sends data only once the handshake completed.
			f.sent += uint32(len(p.Payload))
			t.establish(f)
			t.buffer(&f.server, p.Payload)
			f.tg.service(portKey{packet.ProtoTCP, f.key.b.Port()}, parseBanner(f.server))
		}
	}
}

// maxOSPorts is how many ports of a target OS-detection-shaped probes may go
// to before they count as a port scan. nmap uses one open and one closed
// TCP port and one closed UDP port per target; a second run may pick
// another closed port.
const maxOSPorts = 4

// osProbe counts f's probe, shaped like nmap's OS probe name, toward OS
// detection and toward a port record of its own that the report leaves
// out. A source that sends such probes to more than maxOSPorts ports of the
// target is scanning those ports instead: the target's records then count
// from the first such probe, and their probes no longer count as OS
// detection. It returns the record, or nil when the probe has none.
func (t *Tracker) osProbe(f *flow, name string, k recKey, confirmed bool) *record {
	s, tg := f.sess, f.tg
	f.kind, f.osName = flowOS, name
	t.osSent(f)
	if rec := tg.recs[k]; rec != nil && !rec.os {
		// A port probe's record: what nmap reports for the port comes from
		// its port scan, not from its OS probes.
		return nil
	}
	rec := t.record(s, tg, k, f.start)
	if rec == nil {
		return nil
	}
	rec.os = true
	rec.probes++
	rec.last = f.start
	if confirmed {
		s.confirm(tg, rec)
	}
	f.rec, f.probes = rec, 1
	if tg.osPorts == nil {
		tg.osPorts = map[portKey]struct{}{}
	}
	tg.osPorts[k.portKey] = struct{}{}
	if len(tg.osPorts) > maxOSPorts {
		tg.osScan, tg.osPorts = true, nil
		for name, n := range tg.osNames {
			if o := s.os[name]; o != nil {
				if o.sent -= n; o.sent <= 0 {
					delete(s.os, name)
				}
			}
		}
		tg.osNames = nil
	}
	return rec
}

func (t *Tracker) osSent(f *flow) {
	if f.tg.osScan {
		return
	}
	f.sess.osSent(f.osName)
	if f.tg.osNames == nil {
		f.tg.osNames = map[string]int{}
	}
	f.tg.osNames[f.osName]++
}

// osResponse records the host's answer to an OS-detection-shaped probe.
func (t *Tracker) osResponse(f *flow, resp Response, reason string, window uint16) {
	if !f.tg.osScan {
		f.sess.osAnswered(f.osName)
	}
	if f.rec != nil && resp != RespNone {
		f.rec.respond(resp, reason, window)
		f.sess.confirm(f.tg, f.rec)
	}
}

func (t *Tracker) unprobe(f *flow) {
	if f.kind == flowOS && !f.tg.osScan {
		if o := f.sess.os[f.osName]; o != nil {
			if o.sent--; o.sent <= 0 {
				delete(f.sess.os, f.osName)
			}
		}
		if f.tg.osNames[f.osName]--; f.tg.osNames[f.osName] <= 0 {
			delete(f.tg.osNames, f.osName)
		}
	}
	if rec := f.rec; rec != nil {
		rec.probes -= f.probes
		rec.flows--
		if rec.flows <= 0 && !f.sess.done && f.sess.dropRecord(f.tg, rec) {
			f.sess.records--
			t.records--
		}
	}
	f.kind, f.sess, f.tg, f.rec = flowPassive, nil, nil, nil
}

func (t *Tracker) inspectClient(f *flow) {
	s := f.sess
	for i, sig := range clientSignatures {
		if f.matched&(1<<i) != 0 || !sig.match(f.client) {
			continue
		}
		f.matched |= 1 << i
		if sig.script {
			s.scripts[sig.name]++
		} else {
			s.version[sig.name]++
		}
	}
	if !f.inspected {
		if line := httpRequestLine(f.client); line != "" {
			f.inspected = true
			s.note(&s.requests, line)
		} else if bytes.HasPrefix(f.client, []byte("SSH-")) && bytes.ContainsAny(f.client, "\r\n") {
			f.inspected = true
			s.note(&s.idents, printable(firstLine(f.client), 80))
		}
	}
	t.maybeAlert(s)
}

func (t *Tracker) handleUDP(p *packet.Packet) {
	src := netip.AddrPortFrom(p.Src, p.SrcPort)
	dst := netip.AddrPortFrom(p.Dst, p.DstPort)
	if f := t.udp[flowKey{src, dst}]; f != nil {
		f.last = p.Time
		if f.kind == flowProbe && !f.sess.done {
			f.sess.touch(p.Time)
			f.rec.probes++
			f.probes++
			f.rec.last = p.Time
			f.sess.countProbe(p, true)
		}
		return
	}
	if f := t.udp[flowKey{dst, src}]; f != nil {
		f.last = p.Time
		if f.kind == flowPassive || f.sess.done {
			return
		}
		f.tg.up = true
		switch f.kind {
		case flowOS:
			t.osResponse(f, RespUDP, "udp-response", 0)
		case flowProbe:
			f.rec.respond(RespUDP, "udp-response", 0)
			port := f.key.b.Port()
			f.tg.service(portKey{packet.ProtoUDP, port}, parseUDPBanner(port, p.Payload))
		}
		return
	}
	k := flowKey{src, dst}
	if t.outbound(p) {
		t.put(t.udp, &flow{key: k, start: p.Time, last: p.Time})
		return
	}
	if !t.isTarget(p.Dst) {
		return
	}
	if isTraceroutePort(p.DstPort) {
		if s := t.session(p); s != nil {
			s.touch(p.Time)
			s.traceroute++
		}
		t.put(t.udp, &flow{key: k, start: p.Time, last: p.Time})
		return
	}
	s := t.session(p)
	if s == nil {
		return
	}
	s.touch(p.Time)
	tg := t.target(s, p.Dst)
	if tg == nil {
		s.countProbe(p, true)
		return
	}
	f := &flow{key: k, sess: s, tg: tg, start: p.Time, last: p.Time}
	rk := recKey{portKey{packet.ProtoUDP, p.DstPort}, TechUDP}
	if name := osProbeUDP(p); name != "" && !tg.osScan {
		s.countProbe(p, true)
		t.osProbe(f, name, rk, true)
		t.put(t.udp, f)
		t.maybeAlert(s)
		return
	}
	rec := t.record(s, tg, rk, p.Time)
	if rec == nil {
		s.countProbe(p, true)
		t.maybeAlert(s)
		return
	}
	rec.os = false
	rec.probes++
	rec.last = p.Time
	s.confirm(tg, rec)
	s.countProbe(p, true)
	if len(p.Payload) == 0 {
		s.sigs[sigUDPEmpty]++
	} else if bytes.Contains(p.Payload, []byte("\x07version\x04bind")) {
		s.sigs[sigVersionBind]++
	}
	f.kind, f.rec, f.probes = flowProbe, rec, 1
	t.put(t.udp, f)
	t.maybeAlert(s)
}

func discoveryLabel(k packet.ICMPKind) string {
	switch k {
	case packet.TimestampRequest:
		return discTS
	case packet.MaskRequest:
		return discMask
	}
	return discEcho
}

func replyKind(k packet.ICMPKind) packet.ICMPKind {
	switch k {
	case packet.EchoReply:
		return packet.EchoRequest
	case packet.TimestampReply:
		return packet.TimestampRequest
	case packet.MaskReply:
		return packet.MaskRequest
	}
	return k
}

func (t *Tracker) handleICMP(p *packet.Packet) {
	k := p.ICMPKind()
	switch k {
	case packet.EchoRequest, packet.TimestampRequest, packet.MaskRequest:
		if t.outbound(p) || !t.isTarget(p.Dst) {
			return
		}
		s := t.session(p)
		if s == nil {
			return
		}
		s.touch(p.Time)
		tg := t.target(s, p.Dst)
		if tg == nil {
			return
		}
		pr := &icmpProbe{sess: s, tg: tg, at: p.Time}
		if name := osProbeICMP(p); name != "" && k == packet.EchoRequest && p.Proto == packet.ProtoICMP {
			s.osSent(name)
			pr.os = name
		} else {
			pr.label = discoveryLabel(k)
			s.discover(pr.label, p.Time)
			if k == packet.EchoRequest && len(p.Payload) == 0 {
				s.sigs[sigEmptyPing]++
			}
		}
		if t.room() {
			t.icmp[icmpKey{p.Src, p.Dst, k, p.ICMP.ID, p.ICMP.Seq}] = pr
		}
		t.maybeAlert(s)
	case packet.EchoReply, packet.TimestampReply, packet.MaskReply:
		key := icmpKey{p.Dst, p.Src, replyKind(k), p.ICMP.ID, p.ICMP.Seq}
		pr := t.icmp[key]
		if pr == nil || pr.sess.done {
			return
		}
		delete(t.icmp, key)
		pr.tg.up = true
		if pr.os != "" {
			pr.sess.osAnswered(pr.os)
		} else if d := pr.sess.discovery[pr.label]; d != nil {
			d.answered = true
		}
	case packet.PortUnreach, packet.ProtoUnreach, packet.Unreachable:
		in := p.ICMP.Inner
		if in == nil {
			return
		}
		var f *flow
		a, b := netip.AddrPortFrom(in.Src, in.SrcPort), netip.AddrPortFrom(in.Dst, in.DstPort)
		switch in.Proto {
		case packet.ProtoTCP:
			f = t.tcp[flowKey{a, b}]
		case packet.ProtoUDP:
			f = t.udp[flowKey{a, b}]
		default:
			f = t.other[protoKey{in.Src, in.Dst, in.Proto}]
		}
		if f == nil || f.kind == flowPassive || f.sess == nil || f.sess.done {
			return
		}
		if p.Src == in.Dst {
			f.tg.up = true
		}
		resp := RespUnreach
		switch k {
		case packet.PortUnreach:
			resp = RespPortUnreach
		case packet.ProtoUnreach:
			resp = RespProtoUnreach
		}
		reason := p.UnreachReason()
		if p.Src != in.Dst {
			reason += " from " + p.Src.String()
		}
		switch f.kind {
		case flowOS:
			t.osResponse(f, resp, reason, 0)
		case flowProbe:
			f.rec.respond(resp, reason, 0)
			f.sess.confirm(f.tg, f.rec)
		}
	}
}

func (t *Tracker) handleOther(p *packet.Packet) {
	if f := t.other[protoKey{p.Src, p.Dst, p.Proto}]; f != nil {
		f.last = p.Time
		if f.kind == flowProbe && !f.sess.done {
			f.sess.touch(p.Time)
			f.rec.probes++
			f.sess.countProbe(p, true)
		}
		return
	}
	if f := t.other[protoKey{p.Dst, p.Src, p.Proto}]; f != nil {
		f.last = p.Time
		if f.kind == flowProbe && !f.sess.done {
			f.tg.up = true
			f.rec.respond(RespProto, "proto-response", 0)
		}
		return
	}
	k := protoKey{p.Src, p.Dst, p.Proto}
	if t.outbound(p) {
		if t.room() {
			t.other[k] = &flow{start: p.Time, last: p.Time}
		}
		return
	}
	if !t.isTarget(p.Dst) || !p.Dst.IsGlobalUnicast() && !p.Dst.IsLoopback() && !p.Dst.IsPrivate() {
		return
	}
	s := t.session(p)
	if s == nil {
		return
	}
	s.touch(p.Time)
	s.countProbe(p, true)
	tg := t.target(s, p.Dst)
	if tg == nil {
		return
	}
	rec := t.record(s, tg, recKey{portKey{protoIP, uint16(p.Proto)}, TechIPProto}, p.Time)
	if rec == nil {
		t.maybeAlert(s)
		return
	}
	rec.probes++
	rec.last = p.Time
	s.confirm(tg, rec)
	if t.room() {
		t.other[k] = &flow{kind: flowProbe, sess: s, tg: tg, rec: rec, start: p.Time, last: p.Time, probes: 1}
	}
	t.maybeAlert(s)
}

// Tick advances the clock: sessions idle past SessionIdle are finalized and
// stale flows are dropped. Call it periodically with wall-clock time (live)
// or packet time (offline).
func (t *Tracker) Tick(now time.Time) {
	if now.After(t.now) {
		t.now = now
	}
	for _, s := range t.sessions {
		idle := t.now.Sub(s.last)
		switch {
		case s.alerted && (idle >= t.cfg.SessionIdle || t.now.Sub(s.first) >= t.cfg.SessionMax):
			t.finalize(s)
		case s.alerted && !s.alertSent && !t.now.Before(s.alertDue):
			t.sendAlert(s)
		case !s.alerted && idle >= t.cfg.DormantTTL:
			t.drop(s)
		}
	}
	if t.now.Sub(t.lastGC) >= 5*time.Second {
		t.gcFlows()
		t.lastGC = t.now
	}
	if len(t.fflows) > 0 || len(t.fagg) > 0 {
		t.followTick(false)
	}
}

// Flush finalizes every qualifying session (end of an offline capture) and
// hands over pending follow-up observations.
func (t *Tracker) Flush() {
	// Follow-ups first: a running scan's flows are recognised (and left out)
	// only while its session still exists.
	t.followTick(true)
	var list []*Session
	for _, s := range t.sessions {
		if s.alerted {
			list = append(list, s)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].first.Before(list[j].first) })
	for _, s := range list {
		t.finalize(s)
	}
}

func (t *Tracker) finalize(s *Session) {
	if s.done {
		return
	}
	s.alertSent = true
	r := t.build(s, true)
	t.drop(s)
	// Decoy matching needs only the source, start and probe order; flows
	// still pointing at the rest see the session is done.
	s.targets, s.distinct, s.probeTimes = nil, nil, nil
	if len(t.recent) >= maxRecent {
		t.recent = append(t.recent[:0], t.recent[len(t.recent)-maxRecent+1:]...)
	}
	t.recent = append(t.recent, s)
	if t.emit != nil {
		t.emit(r)
	}
}

func (t *Tracker) gcFlows() {
	stale := func(f *flow, idle time.Duration) bool {
		if f.sess != nil && f.sess.done {
			return true
		}
		if f.closed && t.now.Sub(f.closedAt) > 15*time.Second {
			return true
		}
		return t.now.Sub(f.last) > idle
	}
	t.buffered = 0
	for k, f := range t.tcp {
		if stale(f, t.cfg.FlowIdle) {
			delete(t.tcp, k)
			continue
		}
		t.buffered += len(f.client) + len(f.server)
	}
	for k, f := range t.udp {
		if stale(f, 2*time.Minute) {
			delete(t.udp, k)
		}
	}
	for k, f := range t.other {
		if stale(f, 2*time.Minute) {
			delete(t.other, k)
		}
	}
	for k, pr := range t.icmp {
		if pr.sess.done || t.now.Sub(pr.at) > 30*time.Second {
			delete(t.icmp, k)
		}
	}
	keep := t.recent[:0]
	for _, s := range t.recent {
		if t.now.Sub(s.last) < 2*time.Minute {
			keep = append(keep, s)
		}
	}
	t.recent = keep
}
