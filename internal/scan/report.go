package scan

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/netgroup"
	"github.com/romeq/netmore/internal/packet"
)

type Report struct {
	ID     string     `json:"id"`
	Final  bool       `json:"final"`
	Source netip.Addr `json:"source"`
	// SourceNet is the source's group when it is wider than one address
	// (an IPv6 /64), and SourceAddrs the addresses of it that sent probes
	// when there were several; MoreSourceAddrs says the list is cut short.
	SourceNet       netip.Prefix       `json:"source_net,omitzero"`
	SourceAddrs     []netip.Addr       `json:"source_addresses,omitempty"`
	MoreSourceAddrs bool               `json:"more_source_addresses,omitempty"`
	SourceMAC       string             `json:"source_mac,omitempty"`
	Start           time.Time          `json:"start"`
	End             time.Time          `json:"end"`
	Tool            string             `json:"tool"`
	Techniques      []TechniqueSummary `json:"techniques,omitempty"`
	Discovery       []string           `json:"discovery,omitempty"`
	OSDetection     *OSDetection       `json:"os_detection,omitempty"`
	VersionScan     bool               `json:"version_scan,omitempty"`
	Banners         bool               `json:"banners,omitempty"`
	DefaultScripts  bool               `json:"default_scripts,omitempty"`
	VersionProbes   []string           `json:"version_probes,omitempty"`
	ScriptProbes    []string           `json:"script_probes,omitempty"`
	Requests        []string           `json:"requests,omitempty"`
	ClientIdents    []string           `json:"client_idents,omitempty"`
	Signatures      []string           `json:"signatures,omitempty"`
	Command         string             `json:"command"`
	Ports           string             `json:"ports,omitempty"`
	Timing          string             `json:"timing,omitempty"`
	Probes          int                `json:"probes"`
	PortsProbed     int                `json:"ports_probed"`
	Targets         []TargetReport     `json:"targets"`
	Path            PathInfo           `json:"path"`
	Traceroute      bool               `json:"traceroute,omitempty"`
	Decoys          []netip.Addr       `json:"decoys,omitempty"`
	// Handshake is true once the source completed a TCP handshake with this
	// host, which proves its address; any other probe can be forged.
	Handshake bool `json:"handshake,omitempty"`
	// Fragmented is true when most probes arrived as IP fragments (-f,
	// --mtu), which the host reassembled.
	Fragmented bool     `json:"fragmented,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	Output     string   `json:"output"`
}

type TechniqueSummary struct {
	Name   string `json:"name"`
	Flag   string `json:"flag"`
	Probes int    `json:"probes"`
	Ports  int    `json:"ports"`
}

type OSDetection struct {
	Sent     []string `json:"sent"`
	Answered []string `json:"answered"`
	Exposed  string   `json:"exposed,omitempty"`
}

// Obtained reports whether enough probes were answered for nmap to match a
// fingerprint; with fewer it only guesses ("test conditions non-ideal").
func (o *OSDetection) Obtained() bool { return len(o.Answered) >= 13 }

type PathInfo struct {
	ObservedTTL int    `json:"observed_ttl,omitempty"`
	InitialTTL  int    `json:"initial_ttl,omitempty"`
	Hops        int    `json:"hops"`
	OSGuess     string `json:"os_guess,omitempty"`
	Randomized  bool   `json:"ttl_randomized,omitempty"`
}

type TargetReport struct {
	Address netip.Addr     `json:"address"`
	HostUp  bool           `json:"host_up"`
	Latency time.Duration  `json:"latency_ns,omitempty"`
	Ports   []PortResult   `json:"ports,omitempty"`
	Hidden  []HiddenGroup  `json:"hidden,omitempty"`
	States  map[string]int `json:"states"`
}

type PortResult struct {
	Port      uint16 `json:"port"`
	Proto     string `json:"proto"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
	Service   string `json:"service"`
	Version   string `json:"version,omitempty"`
	Probes    int    `json:"probes"`
	Technique string `json:"technique"`
}

type HiddenGroup struct {
	Technique string `json:"technique"`
	Proto     string `json:"proto"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
	Count     int    `json:"count"`
}

// hideThreshold mirrors nmap: a state with more ports than this is
// summarised on a "Not shown" line instead of listed.
const hideThreshold = 25

func protoName(p uint8) string {
	switch p {
	case packet.ProtoTCP:
		return "tcp"
	case packet.ProtoUDP:
		return "udp"
	}
	return "ip"
}

// From names the source: its address, or its network when several of the
// network's addresses sent probes.
func (r *Report) From() string {
	if len(r.SourceAddrs) < 2 {
		return r.Source.String()
	}
	return fmt.Sprintf("%s (%s addresses)", r.SourceNet, r.addrCount())
}

func (r *Report) addrCount() string {
	if r.MoreSourceAddrs {
		return strconv.Itoa(len(r.SourceAddrs)) + "+"
	}
	return strconv.Itoa(len(r.SourceAddrs))
}

func (r *Report) TechniqueNames() []string {
	var out []string
	for _, t := range r.Techniques {
		out = append(out, fmt.Sprintf("%s (%s)", t.Name, t.Flag))
	}
	if len(r.Techniques) == 0 && len(r.Discovery) > 0 {
		out = append(out, "host discovery (-sn)")
	}
	if r.VersionScan {
		out = append(out, "service/version detection (-sV)")
	}
	if r.OSDetection != nil {
		out = append(out, "OS detection (-O)")
	}
	switch {
	case r.DefaultScripts:
		out = append(out, "NSE default scripts (-sC)")
	case len(r.ScriptProbes) > 0 && !r.VersionScan:
		out = append(out, "NSE scripts (--script)")
	}
	return out
}

func (r *Report) Count(state string) int {
	n := 0
	for _, t := range r.Targets {
		n += t.States[state]
	}
	return n
}

// Exposed lists the open ports as the scanner saw them.
func (r *Report) Exposed() []string {
	var out []string
	for _, t := range r.Targets {
		for _, p := range t.Ports {
			if p.State != "open" {
				continue
			}
			s := fmt.Sprintf("%d/%s %s", p.Port, p.Proto, p.Service)
			if p.Version != "" {
				s += " (" + p.Version + ")"
			}
			out = append(out, s)
		}
	}
	return out
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func (t *Tracker) build(s *Session, final bool) *Report {
	r := &Report{
		ID:         s.id,
		Final:      final,
		Source:     s.src,
		SourceMAC:  s.mac,
		Start:      s.first,
		End:        s.last,
		Probes:     s.probes,
		Handshake:  s.handshakes > 0,
		Fragmented: s.fragmented > 0 && s.fragmented*2 >= s.probes,
	}
	if netgroup.Wide(s.net) {
		r.SourceNet = s.net
		if len(s.addrs) > 1 {
			r.SourceAddrs = slices.Clone(s.addrs)
			r.MoreSourceAddrs = s.moreAddrs
		}
	}

	excluded := map[*record]bool{}
	var discStart time.Time
	for label, d := range s.discovery {
		if label == discEcho || label == discTS {
			if discStart.IsZero() || d.first.Before(discStart) {
				discStart = d.first
			}
		}
	}
	discLabels := map[string]bool{}
	for l := range s.discovery {
		discLabels[l] = true
	}
	if !discStart.IsZero() {
		for _, tg := range s.targets {
			for k, label := range map[recKey]string{
				{portKey{packet.ProtoTCP, 443}, TechSYN}: discSYN,
				{portKey{packet.ProtoTCP, 80}, TechACK}:  discACK,
			} {
				rec := tg.recs[k]
				if rec == nil || absDur(rec.first.Sub(discStart)) > 2*time.Second {
					continue
				}
				discLabels[label] = true
				if rec.flows == 1 {
					excluded[rec] = true
				}
			}
		}
	}
	for _, l := range []string{discEcho, discTS, discMask, discSYN, discACK} {
		if discLabels[l] {
			r.Discovery = append(r.Discovery, l)
		}
	}

	nse := len(s.scripts) > 0
	named := false
	for name := range s.version {
		named = named || name != "NULL"
	}
	r.Banners = s.followups > 0 || len(s.version) > 0 || nse
	r.VersionScan = named || s.followups > 0 && !nse
	r.DefaultScripts = defaultScripts(s)

	// NSE scripts probe a few UDP services themselves (ms-sql-info, ...);
	// that is not a -sU scan.
	if nse {
		var udp []*record
		for _, tg := range s.targets {
			for _, rec := range tg.recs {
				if rec.tech == TechUDP && !rec.needsConfirm && !tg.osOnly(rec) {
					udp = append(udp, rec)
				}
			}
		}
		if len(udp) > 0 && len(udp) <= 2 {
			var ports []string
			for _, rec := range udp {
				excluded[rec] = true
				ports = append(ports, fmt.Sprintf("%d/udp", rec.key.port))
			}
			sort.Strings(ports)
			r.Notes = append(r.Notes, "NSE scripts also probed "+strings.Join(ports, ", "))
		}
	}
	aggProbes := map[Technique]int{}
	aggPorts := map[Technique]int{}
	tcpPorts := map[uint16]bool{}
	udpPorts := map[uint16]bool{}
	for _, tg := range s.sortedTargets() {
		var recs []*record
		for _, rec := range tg.recs {
			if excluded[rec] || rec.needsConfirm || tg.osOnly(rec) {
				continue
			}
			recs = append(recs, rec)
			aggProbes[rec.tech] += rec.probes
			aggPorts[rec.tech]++
			switch rec.key.proto {
			case packet.ProtoTCP:
				tcpPorts[rec.key.port] = true
			case packet.ProtoUDP:
				udpPorts[rec.key.port] = true
			}
		}
		if len(recs) == 0 && !tg.up && len(s.targets) > 1 {
			continue
		}
		r.Targets = append(r.Targets, buildTarget(tg, recs, r.Banners))
		r.PortsProbed += len(recs)
	}
	for _, tech := range techOrder {
		if aggPorts[tech] > 0 {
			r.Techniques = append(r.Techniques, TechniqueSummary{Name: tech.Name(), Flag: tech.Flag(), Probes: aggProbes[tech], Ports: aggPorts[tech]})
		}
	}

	if len(s.os) > 0 {
		o := &OSDetection{Exposed: t.cfg.LocalOS}
		for _, name := range osProbeOrder {
			if p := s.os[name]; p != nil {
				o.Sent = append(o.Sent, name)
				if p.answered {
					o.Answered = append(o.Answered, name)
				}
			}
		}
		r.OSDetection = o
	}
	r.VersionProbes = sortedKeys(s.version)
	r.ScriptProbes = sortedKeys(s.scripts)
	r.Requests = append([]string(nil), s.requests...)
	r.ClientIdents = append([]string(nil), s.idents...)
	r.Traceroute = s.traceroute > 0
	r.Path = pathInfo(s)
	r.Tool = toolOf(s, r)
	r.Signatures = signatureText(s, r)
	flag, desc := timing(s.probeTimes)
	r.Timing = desc
	r.Command = command(r, flag, tcpPorts, udpPorts)
	r.Ports = targetedPorts(tcpPorts, udpPorts)
	if final {
		r.Decoys = t.decoys(s)
	}
	r.Notes = append(notes(s, r), r.Notes...)
	r.Output = Render(r)
	return r
}

func buildTarget(tg *target, recs []*record, withVersion bool) TargetReport {
	tr := TargetReport{Address: tg.addr, HostUp: tg.up, States: map[string]int{}}
	if len(tg.rtts) > 0 {
		rt := append([]time.Duration(nil), tg.rtts...)
		sort.Slice(rt, func(i, j int) bool { return rt[i] < rt[j] })
		tr.Latency = rt[len(rt)/2]
	}
	byTech := map[Technique][]PortResult{}
	for _, rec := range recs {
		state, reason := rec.state()
		pr := PortResult{
			Port:      rec.key.port,
			Proto:     protoName(rec.key.proto),
			State:     state,
			Reason:    reason,
			Service:   serviceName(rec.key.proto, rec.key.port),
			Probes:    rec.probes,
			Technique: rec.tech.Flag(),
		}
		if withVersion && state == "open" {
			if svc, ok := tg.services[rec.key]; ok && svc.score() > 0 {
				if svc.Name != "" {
					pr.Service = svc.Name
				}
				pr.Version = svc.String()
			}
		}
		tr.States[state]++
		byTech[rec.tech] = append(byTech[rec.tech], pr)
	}
	for _, tech := range techOrder {
		list := byTech[tech]
		if len(list) == 0 {
			continue
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Port < list[j].Port })
		counts := map[string]int{}
		reasons := map[string]map[string]int{}
		for _, p := range list {
			counts[p.State]++
			if reasons[p.State] == nil {
				reasons[p.State] = map[string]int{}
			}
			reasons[p.State][p.Reason]++
		}
		hidden := map[string]bool{}
		for state, n := range counts {
			if n > hideThreshold {
				hidden[state] = true
				tr.Hidden = append(tr.Hidden, HiddenGroup{Technique: tech.Flag(), Proto: list[0].Proto, State: state, Reason: topKey(reasons[state]), Count: n})
			}
		}
		for _, p := range list {
			if !hidden[p.State] {
				tr.Ports = append(tr.Ports, p)
			}
		}
	}
	sort.SliceStable(tr.Hidden, func(i, j int) bool { return tr.Hidden[i].Count > tr.Hidden[j].Count })
	return tr
}

func topKey(m map[string]int) string {
	best, n := "", -1
	for k, v := range m {
		if v > n || v == n && k < best {
			best, n = k, v
		}
	}
	return best
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func initialTTL(ttl int) int {
	for _, c := range []int{32, 64, 128, 255} {
		if ttl <= c {
			return c
		}
	}
	return 255
}

func modeTTL(m map[uint8]int) (int, int) {
	best, n, total := 0, 0, 0
	for k, v := range m {
		total += v
		if v > n || v == n && int(k) > best {
			best, n = int(k), v
		}
	}
	return best, total
}

func pathInfo(s *Session) PathInfo {
	var pi PathInfo
	lo, hi, rawN := 256, -1, 0
	for k, v := range s.rawTTL {
		rawN += v
		lo = min(lo, int(k))
		hi = max(hi, int(k))
	}
	pi.Randomized = rawN >= 5 && hi-lo >= 4
	nmapRaw := s.sigs[sigNmapSYN]+s.sigs[sigNmapBare] > 0 || len(s.os) > 0
	if ttl, n := modeTTL(s.stackTTL); n > 0 {
		pi.ObservedTTL = ttl
	} else if rawN >= 5 && !pi.Randomized && !nmapRaw {
		// Crafted packets only say something about distance when their TTL
		// is constant; nmap randomises it per probe.
		pi.ObservedTTL = hi
	}
	if pi.ObservedTTL > 0 {
		pi.InitialTTL = initialTTL(pi.ObservedTTL)
		pi.Hops = pi.InitialTTL - pi.ObservedTTL
		switch pi.InitialTTL {
		case 64:
			pi.OSGuess = "Linux/BSD/macOS-like stack (initial TTL 64)"
		case 128:
			pi.OSGuess = "Windows-like stack (initial TTL 128)"
		case 255:
			pi.OSGuess = "network device/Solaris-like stack (initial TTL 255)"
		case 32:
			pi.OSGuess = "legacy stack (initial TTL 32)"
		}
	}
	return pi
}

func toolOf(s *Session, r *Report) string {
	switch {
	case s.sigs[sigNmapSYN] > 0 || s.sigs[sigNmapBare] > 0 || len(s.os) > 0 || len(s.scripts) > 0 || s.strongVersionProbe():
		return "nmap"
	case s.sigs[sigZmap] > 0:
		return "ZMap"
	case s.sigs[sigRawSYN] > 0:
		return "raw-packet scanner (masscan-like)"
	case s.sigs[sigEmptyPing] > 0 && len(r.Discovery) >= 2:
		return "nmap"
	}
	for _, tech := range r.Techniques {
		if tech.Flag != "-sT" {
			return "raw-packet scanner"
		}
	}
	if len(r.Techniques) > 0 {
		return "OS-socket scanner (nmap -sT, netcat, scripts)"
	}
	return "unknown"
}

func signatureText(s *Session, r *Report) []string {
	var out []string
	add := func(cond bool, text string) {
		if cond {
			out = append(out, text)
		}
	}
	add(s.sigs[sigNmapSYN] > 0, fmt.Sprintf("%d raw SYN probes shaped like nmap's (window 1024-4096, single MSS 1460 option)", s.sigs[sigNmapSYN]))
	add(s.sigs[sigNmapBare] > 0, fmt.Sprintf("%d raw probes with nmap window sizes and no TCP options", s.sigs[sigNmapBare]))
	add(s.sigs[sigZmap] > 0, "IP ID 54321 on probes (ZMap default)")
	add(s.sigs[sigRawSYN] > 0, fmt.Sprintf("%d SYN probes without TCP options (raw-packet scanner)", s.sigs[sigRawSYN]))
	add(r.Path.Randomized, "IP TTL varies between probes (nmap randomises raw-packet TTLs)")
	add(len(s.os) > 0, fmt.Sprintf("nmap OS-detection probe set: %s", strings.Join(r.OSDetection.sentOrNil(), ", ")))
	add(s.sigs[sigEmptyPing] > 0, "ICMP echo requests with an empty payload (nmap host discovery)")
	add(s.sigs[sigUDPEmpty] > 0 && len(r.Techniques) > 0, fmt.Sprintf("%d empty UDP datagrams", s.sigs[sigUDPEmpty]))
	add(s.sigs[sigVersionBind] > 0, "DNS CHAOS version.bind query (DNS server fingerprinting)")
	for _, v := range r.VersionProbes {
		out = append(out, "nmap service probe: "+v)
	}
	for _, v := range r.ScriptProbes {
		out = append(out, "Nmap Scripting Engine: "+v)
	}
	return out
}

// defaultScripts looks for traffic that only nmap's "default" NSE category
// produces; -sV on its own runs "version" scripts (/HNAP1, /evox/about,
// POST /sdk, nmaplowercheck), which are not evidence of -sC.
func defaultScripts(s *Session) bool {
	if s.scripts["NSE ssh client"] > 0 {
		return true
	}
	for _, r := range s.requests {
		for _, m := range []string{"/robots.txt", "OPTIONS ", "PROPFIND ", "/.git/HEAD", "/favicon.ico"} {
			if strings.Contains(r, m) {
				return true
			}
		}
	}
	return false
}

func (o *OSDetection) sentOrNil() []string {
	if o == nil {
		return nil
	}
	return o.Sent
}

func timing(times []time.Time) (string, string) {
	if len(times) < 3 {
		return "", ""
	}
	ts := append([]time.Time(nil), times...)
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	gaps := make([]time.Duration, 0, len(ts)-1)
	for i := 1; i < len(ts); i++ {
		gaps = append(gaps, ts[i].Sub(ts[i-1]))
	}
	sort.Slice(gaps, func(i, j int) bool { return gaps[i] < gaps[j] })
	med := gaps[len(gaps)/2]
	switch {
	case med >= 250*time.Second:
		return "-T0", "paranoid: one probe every ~5 minutes (-T0)"
	case med >= 10*time.Second:
		return "-T1", "sneaky: one probe every ~15 seconds (-T1)"
	case med >= 300*time.Millisecond:
		return "-T2", "polite: one probe every ~0.4 seconds (-T2)"
	}
	span := ts[len(ts)-1].Sub(ts[0]).Seconds()
	if span <= 0 {
		return "", "burst"
	}
	return "", fmt.Sprintf("parallel probing at ~%s probes/s (-T3/-T4)", strconv.FormatFloat(float64(len(ts)-1)/span, 'f', 0, 64))
}

func portList(set map[uint16]bool) []uint16 {
	out := make([]uint16, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func ranges(ports []uint16) string {
	var b strings.Builder
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		if j > i {
			fmt.Fprintf(&b, "%d-%d", ports[i], ports[j])
		} else {
			fmt.Fprintf(&b, "%d", ports[i])
		}
		i = j + 1
	}
	return b.String()
}

func contiguous(ports []uint16) bool {
	return len(ports) > 1 && int(ports[len(ports)-1]-ports[0]) == len(ports)-1
}

// portSpec returns the -p argument nmap would need, or "" for nmap's
// default top-1000 port list.
func portSpec(ports []uint16) (spec string, isDefault bool) {
	n := len(ports)
	switch {
	case n >= 65000:
		return "-", false
	case contiguous(ports):
		return ranges(ports), false
	case n >= 995 && n <= 1005:
		return "", true
	case n >= 98 && n <= 102:
		return "F", false
	}
	s := ranges(ports)
	if len(s) > 120 {
		s = s[:strings.LastIndexByte(s[:120], ',')] + ",..."
	}
	return s, false
}

func portLabel(set map[uint16]bool) string {
	spec, isDefault := portSpec(portList(set))
	switch {
	case isDefault:
		return "top 1000"
	case spec == "F":
		return "top 100"
	case spec == "-":
		return "all"
	}
	return spec
}

func targetedPorts(tcp, udp map[uint16]bool) string {
	switch {
	case len(tcp) > 0 && len(udp) > 0:
		return "tcp " + portLabel(tcp) + ", udp " + portLabel(udp)
	case len(tcp) > 0:
		return portLabel(tcp)
	case len(udp) > 0:
		return "udp " + portLabel(udp)
	}
	return ""
}

func command(r *Report, timingFlag string, tcp, udp map[uint16]bool) string {
	args := []string{"nmap"}
	for _, t := range r.Techniques {
		args = append(args, t.Flag)
	}
	if len(r.Techniques) == 0 && len(r.Discovery) > 0 {
		args = append(args, "-sn")
	}
	os := r.OSDetection != nil
	nse := r.DefaultScripts
	if r.VersionScan && os && nse {
		args = append(args, "-A")
	} else {
		if r.VersionScan {
			args = append(args, "-sV")
		}
		if os {
			args = append(args, "-O")
		}
		if nse {
			args = append(args, "-sC")
		} else if len(r.ScriptProbes) > 0 && !r.VersionScan {
			args = append(args, "--script <unknown>")
		}
	}
	if timingFlag != "" {
		args = append(args, timingFlag)
	}
	if r.Fragmented {
		args = append(args, "-f")
	}
	raw := false
	for _, t := range r.Techniques {
		if t.Flag != "-sT" {
			raw = true
		}
	}
	if raw && len(r.Discovery) == 0 && r.Path.Hops > 0 && r.Tool == "nmap" {
		args = append(args, "-Pn")
	}
	tl, ul := portList(tcp), portList(udp)
	switch {
	case len(ul) == 0 && len(tl) > 0:
		if s, def := portSpec(tl); !def {
			args = append(args, portArg(s))
		}
	case len(tl) == 0 && len(ul) > 0:
		if s, def := portSpec(ul); !def {
			args = append(args, portArg(s))
		}
	case len(tl) > 0:
		ts, tdef := portSpec(tl)
		us, udef := portSpec(ul)
		if !tdef || !udef {
			if ts == "" {
				ts = "<top-1000>"
			}
			if us == "" {
				us = "<top-1000>"
			}
			args = append(args, "-p", "T:"+ts+",U:"+us)
		}
	}
	for _, tg := range r.Targets {
		args = append(args, tg.Address.String())
	}
	return strings.Join(args, " ")
}

func portArg(s string) string {
	switch s {
	case "-":
		return "-p-"
	case "F":
		return "-F"
	}
	return "-p " + s
}

func notes(s *Session, r *Report) []string {
	var out []string
	if !r.Final {
		out = append(out, "scan still in progress; this is a partial view")
	}
	if s.halfOpen > 0 {
		out = append(out, fmt.Sprintf("scanner's kernel reset %d half-open connections (SYN-ACK answered with RST)", s.halfOpen))
	}
	if len(r.SourceAddrs) > 1 {
		var as []string
		for _, a := range r.SourceAddrs[:min(len(r.SourceAddrs), 4)] {
			as = append(as, a.String())
		}
		if len(r.SourceAddrs) > 4 || r.MoreSourceAddrs {
			as = append(as, "…")
		}
		out = append(out, fmt.Sprintf("probes came from %s addresses of %s (%s), counted as one source", r.addrCount(), r.SourceNet, strings.Join(as, ", ")))
	}
	if s.fragmented > 0 {
		out = append(out, fmt.Sprintf("%d probes arrived as IP fragments (-f or --mtu), which the host reassembled", s.fragmented))
	}
	if r.Traceroute {
		out = append(out, "traceroute probes seen (--traceroute or -A)")
	}
	if len(r.Decoys) > 0 {
		out = append(out, fmt.Sprintf("identical probe sequence from %d other sources at the same time: likely decoys (-D) or a distributed scan; spoofed sources may be innocent", len(r.Decoys)))
	}
	if r.Path.Hops == 0 && r.Path.ObservedTTL > 0 && s.mac != "" {
		out = append(out, "scanner is on the local network segment (MAC "+s.mac+")")
	}
	if s.capped {
		out = append(out, "more targets and ports than NetMore keeps per source; probes beyond that were counted but are not listed")
	}
	return out
}

func (t *Tracker) decoys(s *Session) []netip.Addr {
	if len(s.order) < 10 {
		return nil
	}
	var out []netip.Addr
	// Spoofed sources can all share one probe order; the search and the list
	// are bounded so that a flood of them costs neither quadratic time nor a
	// report naming every other source.
	check := func(o *Session) {
		if o == s || len(out) >= maxDecoys || len(o.order) < 10 || absDur(o.first.Sub(s.first)) > 10*time.Second {
			return
		}
		n := min(len(o.order), len(s.order))
		same := 0
		for i := 0; i < n; i++ {
			if o.order[i] == s.order[i] {
				same++
			}
		}
		if float64(same)/float64(n) >= 0.8 {
			out = append(out, o.src)
		}
	}
	n := 0
	for _, o := range t.sessions {
		if n++; n > maxDecoyChecks {
			break
		}
		check(o)
	}
	for _, o := range t.recent {
		check(o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}
