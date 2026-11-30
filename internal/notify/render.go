package notify

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

// Every message is rendered from the event's data, short or long, rather
// than cut out of the stored text. A line or section without data is left
// out. Text the remote side chose goes through line, so it cannot start a
// line of its own.
const (
	bullet    = "• "
	subBullet = "   • "
	factSep   = " · "

	shortPorts      = 5
	shortUsers      = 3
	longPorts       = 12
	longUsers       = 10
	longRequests    = 3
	longEntries     = 15
	maxLine         = 160
	maxShortPortArg = 40 // bytes of a -p argument kept in a short message
)

// line makes s one printable line of bounded length.
func line(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	return clip(strings.TrimSpace(s), maxLine)
}

func title(e *event.Event) string {
	s := "[" + strings.ToUpper(e.Severity.String()) + "] "
	if e.Host != "" {
		s += line(e.Host) + ": "
	}
	return s + line(headlineOf(e))
}

func headlineOf(e *event.Event) string {
	src := e.Source
	if bannedBefore(e) && e.Kind != event.SSHLogin && e.Kind != event.ScanVerdict {
		src = "already banned " + src
	}
	if !renderable(e) {
		return e.Title
	}
	switch e.Kind {
	case event.ScanAlert, event.ScanReport:
		src = strings.Replace(src, e.Source, e.Scan.From(), 1)
		if e.Kind == event.ScanAlert {
			return src + " is scanning"
		}
		return scanned(src, e.Scan)
	case event.SSHLogin:
		s := e.SSH.Entry.User + " logged in over SSH"
		if n := e.SSH.PriorFailures; n > 0 && e.Severity >= event.Critical {
			s += " after " + count(n, "failure")
		}
		return s
	case event.SSHBruteforce:
		if e.SSH.Net != "" {
			src = strings.Replace(src, e.Source, e.SSH.Net, 1)
		}
		return fmt.Sprintf("%s is brute-forcing SSH, %s since %s", src, count(e.SSH.Failures, "failure"), clockTime(e.SSH.Since, e.Time))
	case event.ScanVerdict:
		if e.Followup.Indexer != "" {
			src += " (" + e.Followup.Indexer + ")"
		}
		if !e.Followup.First {
			n := 0
			for _, p := range followup.Summarize(e.Followup.Entries) {
				n += p.Count
			}
			return src + " is still active, " + count(n, "new event")
		}
		return src + " " + followup.Phrase(e.Followup.What)
	case event.SetupWarning:
		if n := len(problems(e)); n != 1 {
			return fmt.Sprintf("%d problems keep NetMore from working fully", n)
		}
		return "1 problem keeps NetMore from working fully"
	case event.Test:
		return "test notification"
	}
	return e.Title
}

// renderable reports whether e has the data its kind's layout needs; other
// events show their stored text.
func renderable(e *event.Event) bool {
	switch e.Kind {
	case event.ScanAlert, event.ScanReport:
		return e.Scan != nil
	case event.SSHLogin, event.SSHBruteforce:
		return e.SSH != nil
	case event.ScanVerdict:
		return e.Followup != nil && (!e.Followup.First || followup.Phrase(e.Followup.What) != "")
	case event.SetupWarning, event.Test:
		return true
	}
	return false
}

func shortBody(e *event.Event) string {
	if !renderable(e) {
		return strings.Join(e.Actions, "; ")
	}
	var ls []string
	ban := outcome(e, false)
	switch e.Kind {
	case event.ScanAlert:
		ls = append(ls, join(scanTypes(e.Scan), soFar(e.Scan)), originLine(e, false), ban)
	case event.ScanReport:
		ls = append(ls, shortPortList(e.Scan), shortScan(e.Scan), ban)
	case event.SSHLogin:
		ls = append(ls, loginMethod(e.SSH), originLine(e, true), ban, scannedLine(e))
	case event.SSHBruteforce:
		ls = append(ls, tried(e.SSH), originLine(e, false), ban, scannedLine(e))
	case event.ScanVerdict:
		ls = append(ls, activity(e), ban, firstScan(e))
	case event.SetupWarning:
		ls = problems(e)
	case event.Test:
		ls = append(ls, firstLine(e.Summary))
	}
	if len(e.Past) > 0 && e.Kind != event.Test {
		ls = append(ls, "Previously: "+pastList(e.Past))
	}
	return joinLines(ls)
}

func longBody(e *event.Event) string {
	if !renderable(e) {
		return joinLines([]string{e.Summary, strings.Join(e.Actions, "; ")})
	}
	var parts []string
	if ban := outcome(e, true); ban != "" && e.Kind != event.Test {
		parts = append(parts, "→ "+ban)
	}
	switch e.Kind {
	case event.ScanAlert, event.ScanReport:
		parts = append(parts, scanSections(e.Scan)...)
	case event.SSHLogin:
		parts = append(parts, section("Login at "+e.Time.Local().Format("15:04:05"), loginMethod(e.SSH), scannedLine(e)))
	case event.SSHBruteforce:
		parts = append(parts, section("SSH login attempts", strings.TrimPrefix(triedUsers(e.SSH, longUsers), "Tried "), span(e), scannedLine(e)))
	case event.ScanVerdict:
		head := "What it did"
		if !e.Followup.First {
			head = "New"
		}
		parts = append(parts, section(head, timeline(e)...))
	case event.SetupWarning:
		parts = append(parts, joinLines(problems(e)))
		if fix := fixes(e.Details); fix != "" {
			parts = append(parts, "How to fix\n"+fix)
		}
	case event.Test:
		parts = append(parts, firstLine(e.Summary))
		if e.Scan != nil {
			sample := *e
			sample.Kind, sample.Summary = event.ScanReport, ""
			parts = append(parts, "A scan report looks like this:", scanned(e.Source, e.Scan)+"\n"+longBody(&sample))
		}
		return strings.Join(parts, "\n\n")
	}
	parts = append(parts, originSection(e), pastSection(e.Past))
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), "\n\n")
}

// section is a heading with a bullet per item; a section without items is
// left out.
func section(head string, items ...string) string {
	var b strings.Builder
	for _, it := range items {
		switch {
		case it == "":
		case strings.HasPrefix(it, subBullet):
			b.WriteString("\n" + it)
		default:
			b.WriteString("\n" + bullet + it)
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return head + b.String()
}

func scanned(src string, r *scan.Report) string {
	if r.PortsProbed <= 0 {
		return src + " probed this host"
	}
	s := src + " scanned " + count(r.PortsProbed, "port") + ", "
	for _, st := range []string{"open", "open|filtered", "unfiltered"} {
		if n := max(len(portsIn(r, st)), hiddenCount(r, st)); n > 0 {
			return s + strconv.Itoa(n) + " " + st
		}
	}
	return s + "none open"
}

// hiddenCount is the ports in state of the target with the most; a host
// scanned on two addresses has them twice.
func hiddenCount(r *scan.Report, state string) int {
	n := 0
	for _, t := range r.Targets {
		n = max(n, t.States[state])
	}
	return n
}

// portsIn lists the ports in state, each port and protocol once.
func portsIn(r *scan.Report, state string) []scan.PortResult {
	type key struct {
		port  uint16
		proto string
	}
	at := map[key]int{}
	var out []scan.PortResult
	for _, t := range r.Targets {
		for _, p := range t.Ports {
			if p.State != state {
				continue
			}
			k := key{p.Port, p.Proto}
			if i, ok := at[k]; ok {
				if out[i].Version == "" {
					out[i] = p
				}
				continue
			}
			at[k] = len(out)
			out = append(out, p)
		}
	}
	return out
}

// seenPorts are the open ports, or the open|filtered ones for the scans
// that never see a port open (FIN, NULL, Xmas, UDP).
func seenPorts(r *scan.Report) (ports []scan.PortResult, suffix string) {
	if ports = portsIn(r, "open"); len(ports) > 0 {
		return ports, ""
	}
	if ports = portsIn(r, "open|filtered"); len(ports) > 0 {
		return ports, " (open|filtered)"
	}
	return nil, ""
}

func shortPortList(r *scan.Report) string {
	ports, suffix := seenPorts(r)
	var out []string
	for _, p := range ports[:min(len(ports), shortPorts)] {
		out = append(out, fmt.Sprintf("%d/%s", p.Port, p.Proto))
	}
	var notes []string
	if suffix != "" {
		notes = append(notes, ports[0].State)
	}
	if more := len(ports) - len(out); more > 0 {
		notes = append(notes, fmt.Sprintf("+%d more", more))
	}
	s := strings.Join(out, factSep)
	if len(notes) > 0 {
		s += " (" + strings.Join(notes, ", ") + ")"
	}
	return s
}

// scanTypes names what kinds of scan r was, e.g. "SYN, versions".
func scanTypes(r *scan.Report) string {
	var out []string
	for _, t := range r.Techniques {
		out = append(out, strings.TrimSuffix(strings.TrimPrefix(t.Name, "TCP "), " scan"))
	}
	if len(out) == 0 && len(r.Discovery) > 0 {
		out = append(out, "host discovery")
	}
	if r.VersionScan {
		out = append(out, "versions")
	}
	if r.OSDetection != nil {
		out = append(out, "OS detection")
	}
	if r.DefaultScripts || len(r.ScriptProbes) > 0 && !r.VersionScan {
		out = append(out, "scripts")
	}
	return strings.Join(out, ", ")
}

func toolName(tool string) string {
	switch {
	case tool == "nmap", tool == "ZMap":
		return tool
	case strings.Contains(tool, "masscan-like"):
		return "masscan-like scanner"
	}
	return "unidentified scanner"
}

func shortScan(r *scan.Report) string {
	how := toolName(r.Tool)
	if r.Tool == "nmap" {
		if c := shortCommand(r); c != "" {
			how = c
		}
	}
	return join(scanTypes(r), how, "took "+took(r.End.Sub(r.Start)))
}

// shortCommand is the command without its targets and long port lists.
func shortCommand(r *scan.Report) string {
	var out []string
	fields := strings.Fields(r.Command)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if slices.ContainsFunc(r.Targets, func(t scan.TargetReport) bool { return t.Address.IsValid() && t.Address.String() == f }) {
			continue
		}
		if strings.HasPrefix(f, "-p") {
			arg, n := f, 0
			if f == "-p" && i+1 < len(fields) {
				arg, n = "-p "+fields[i+1], 1
			}
			i += n
			if len(arg) > maxShortPortArg || strings.Contains(arg, "<") {
				continue
			}
			f = arg
		}
		out = append(out, f)
	}
	return line(strings.Join(out, " "))
}

func soFar(r *scan.Report) string {
	if r.PortsProbed <= 0 {
		return ""
	}
	return count(r.PortsProbed, "port") + " so far"
}

func scanSections(r *scan.Report) []string {
	var saw []string
	if o := r.OSDetection; o != nil && o.Obtained() && o.Exposed != "" {
		saw = append(saw, "OS: "+line(o.Exposed))
	}
	ports, suffix := seenPorts(r)
	for _, p := range ports[:min(len(ports), longPorts)] {
		what := p.Version
		if what == "" {
			what = p.Service
		}
		saw = append(saw, strings.TrimRight(fmt.Sprintf("%d/%s  %s", p.Port, p.Proto, line(what)), " ")+suffix)
	}
	if more := len(ports) - longPorts; more > 0 {
		saw = append(saw, fmt.Sprintf("+%d more %s", more, ports[0].State))
	}
	others := "others "
	if len(ports) == 0 {
		others = ""
	}
	for _, st := range []string{"closed", "filtered", "unfiltered", "open|filtered"} {
		if n := hiddenCount(r, st); n > 0 && (len(ports) == 0 || ports[0].State != st || n > len(ports)) {
			if len(ports) > 0 && ports[0].State == st {
				n -= len(ports)
			}
			saw = append(saw, fmt.Sprintf("%d %s%s", n, others, st))
		}
	}

	tools := []string{toolName(r.Tool)}
	if len(r.Requests) > 0 {
		tools = append(tools, "HTTP probes")
	}
	if len(r.ClientIdents) > 0 {
		tools = append(tools, "SSH probes")
	}
	var did []string
	if n := len(r.Requests); n > 0 {
		var reqs []string
		for _, q := range r.Requests[:min(n, longRequests)] {
			reqs = append(reqs, clip(line(q), 60))
		}
		s := "Requested " + strings.Join(reqs, ", ")
		if n > longRequests {
			s += fmt.Sprintf(" (+%d more)", n-longRequests)
		}
		did = append(did, s)
	}
	if r.Command != "" {
		c := line(r.Command)
		if r.Tool != "nmap" {
			c = "Like " + c
		}
		did = append(did, c)
	}
	n := count(r.PortsProbed, "port")
	if r.PortsProbed <= 0 {
		n = count(r.Probes, "probe")
	}
	did = append(did, subBullet+fmt.Sprintf("%s in %s, from %s", n, took(r.End.Sub(r.Start)), r.Start.Local().Format("15:04:05")))
	if o := r.OSDetection; o != nil {
		did = append(did, subBullet+fmt.Sprintf("OS detection: %d of %d probes answered", len(o.Answered), len(o.Sent)))
	}
	if len(r.Decoys) > 0 {
		var ds []string
		for _, d := range r.Decoys[:min(len(r.Decoys), shortPorts)] {
			ds = append(ds, d.String())
		}
		s := "Possible decoys: " + strings.Join(ds, ", ")
		if more := len(r.Decoys) - len(ds); more > 0 {
			s += fmt.Sprintf(" (+%d more)", more)
		}
		did = append(did, s)
	}
	return []string{
		section("Scanner saw and could have fingerprinted", saw...),
		section("Scan ("+strings.Join(tools, ", ")+")", did...),
	}
}

func place(o *event.Origin) string {
	return line(strings.Trim(o.City+", "+o.Country, ", "))
}

func asName(o *event.Origin) string {
	if o.ASN == 0 {
		return ""
	}
	return line(strings.TrimSpace(fmt.Sprintf("AS%d %s", o.ASN, o.ASOrg)))
}

// originLine is where e came from in one line, with its address when the
// title does not have it.
func originLine(e *event.Event, addr bool) string {
	var parts []string
	if addr && e.Source != "" {
		parts = append(parts, e.Source)
	}
	if o := e.Origin; o != nil {
		for _, s := range []string{place(o), asName(o)} {
			if s != "" {
				parts = append(parts, s)
			}
		}
		if o.Indexer != "" {
			parts = append(parts, "known indexer ("+line(o.Indexer)+")")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	if e.SSH != nil && e.SSH.Net != "" && !addr {
		parts = append(parts, "latest from "+e.Source)
	}
	return "From " + strings.Join(parts, "; ")
}

func originSection(e *event.Event) string {
	if e.Source == "" {
		return ""
	}
	head := "From " + line(e.Source)
	o := e.Origin
	if o == nil {
		return head
	}
	if len(o.ReverseDNS) > 0 {
		head += " (" + line(o.ReverseDNS[0]) + ")"
	}
	network := upperFirst(line(o.Network))
	if as := asName(o); as != "" && network != "" {
		network = as + ", " + network
	} else if as != "" {
		network = as
	}
	path := ""
	if o.Hops > 0 {
		path = count(o.Hops, "hop") + " away"
	}
	if ttl := strings.TrimSuffix(firstOf(o.OSGuess, " ("), " stack"); ttl != "" {
		path = strings.TrimPrefix(path+", "+ttl+" TTL", ", ")
	}
	mac, indexer := "", ""
	if o.MAC != "" {
		mac = "Local network, MAC " + line(o.MAC)
	}
	if o.Indexer != "" {
		indexer = "Known indexer (" + line(o.Indexer) + ")"
	}
	if s := section(head, indexer, place(o), network, line(path), mac); s != "" {
		return s
	}
	return head
}

func loginMethod(f *sshmon.Finding) string {
	return joinSep(", ", line(f.Entry.Method), line(f.Entry.Key))
}

func triedUsers(f *sshmon.Finding, n int) string {
	if len(f.Users) == 0 {
		return ""
	}
	users := f.TopUsers(n)
	for i := range users {
		users[i] = clip(line(users[i]), 40)
	}
	s := "Tried " + strings.Join(users, ", ")
	if more := len(f.Users) - len(users); more > 0 {
		s += fmt.Sprintf(" (+%d more)", more)
	}
	return s
}

func tried(f *sshmon.Finding) string { return triedUsers(f, shortUsers) }

func span(e *event.Event) string {
	if e.SSH.Since.IsZero() {
		return count(e.SSH.Failures, "failure")
	}
	return fmt.Sprintf("%s, from %s to %s", count(e.SSH.Failures, "failure"), e.SSH.Since.Local().Format("15:04:05"), e.Time.Local().Format("15:04:05"))
}

func scannedLine(e *event.Event) string {
	s := e.Scanned
	if s == nil {
		return ""
	}
	at := clockTime(s.At, e.Time)
	if s.Source != e.Source {
		return s.Source + ", in the same network, scanned this host at " + at
	}
	return "Scanned this host at " + at
}

// activity counts what a scanner did, apart from its first scan.
func activity(e *event.Event) string {
	users := map[string]int{}
	scans, banned := 0, 0
	var entries []event.Entry
	for _, x := range e.Followup.Entries {
		for u, n := range x.Users {
			users[u] += n
		}
		if x.Kind == event.EntryScan && isFirstScan(e, x) {
			continue
		}
		entries = append(entries, x)
		if x.Kind == event.EntryScan {
			scans += x.Count
			if bannedAt(e, x.First) {
				banned += x.Count
			}
		}
	}
	var facts []string
	for _, p := range followup.Summarize(entries) {
		switch p.Kind {
		case event.PastScan:
			switch {
			case banned == scans:
				facts = append(facts, count(scans, "more scan")+" while banned")
			case banned > 0:
				facts = append(facts, fmt.Sprintf("%s (%d while banned)", count(scans, "more scan"), banned))
			default:
				facts = append(facts, count(scans, "more scan"))
			}
		case event.PastSSHFailure:
			s := pastText(p)
			if len(users) > 0 {
				s += " (" + topUsers(users) + ")"
			}
			facts = append(facts, s)
		default:
			facts = append(facts, pastText(p))
		}
	}
	return join(facts...)
}

func isFirstScan(e *event.Event, x event.Entry) bool {
	sc := e.Followup.Scan
	return sc != nil && (x.ID != "" && x.ID == sc.ID || x.First.Equal(sc.First))
}

// bannedAt reports whether a verdict's source was banned at t.
func bannedAt(e *event.Event, t time.Time) bool {
	if e.Ban != nil && e.Ban.Prior != nil && e.Ban.Prior.At.Before(t) && e.Ban.Prior.InForce(t) {
		return true
	}
	for _, x := range e.Followup.Entries {
		ban := event.PriorBan{At: x.First}
		if x.Kind == event.EntryBan && x.First.Before(t) && ban.InForce(t) {
			return true
		}
	}
	return false
}

func topUsers(users map[string]int) string {
	var out []string
	for _, u := range (sshmon.Finding{Users: users}).TopUsers(shortUsers) {
		if i := strings.LastIndex(u, "×"); i >= 0 {
			u = u[:i]
		}
		out = append(out, clip(line(u), 40))
	}
	s := strings.Join(out, ", ")
	if more := len(users) - len(out); more > 0 {
		s += fmt.Sprintf(" +%d more", more)
	}
	return s
}

func firstScan(e *event.Event) string {
	sc := e.Followup.Scan
	if sc == nil || sc.Text == "" {
		return ""
	}
	return "Scanned " + clockTime(sc.First, e.Time) + ": " + line(sc.Text)
}

func timeline(e *event.Event) []string {
	entries := e.Followup.Entries
	var out []string
	if skip := len(entries) - longEntries; skip > 0 {
		out = append(out, fmt.Sprintf("+%d earlier", skip))
		entries = entries[skip:]
	}
	for _, x := range entries {
		text := line(followup.Line(x))
		switch x.Kind {
		case event.EntryScan:
			how := "Scan"
			if x.Tool != "" {
				how += " (" + toolName(x.Tool) + ")"
			}
			if bannedAt(e, x.First) {
				how += " while banned"
			}
			text = how + ": " + text
		case event.EntryBan:
			text = upperFirst(banText(x.Text))
		case event.EntrySSHFailures, event.EntrySSHLogin, event.EntrySSHProbe:
		default:
			text = line(followup.PortLabel(x)) + "  " + text
		}
		out = append(out, clockTime(x.First, e.Time)+"  "+text)
	}
	return out
}

// banText drops the event kind and the backends' names from a ban entry,
// "banned via fail2ban jail netmore (scan_report)".
func banText(s string) string {
	s = firstOf(s, " (")
	how, via, ok := strings.Cut(s, " via ")
	if !ok {
		return line(s)
	}
	names := strings.Split(via, ", ")
	for i := range names {
		names[i] = backendName(names[i])
	}
	return line(how) + " via " + strings.Join(names, ", ")
}

var pastNouns = map[event.PastKind]string{
	event.PastScan: "scan", event.PastSSHProbe: "SSH probe", event.PastSSHFailure: "failed SSH login", event.PastSSHLogin: "SSH login",
	event.PastSSHConn: "SSH connection", event.PastHTTP: "HTTP connection", event.PastConn: "connection", event.PastRefused: "refused connection",
	event.PastUDP: "UDP datagram", event.PastBlocked: "blocked attempt", event.PastNoReply: "unanswered attempt",
}

func pastText(p event.Past) string {
	noun := pastNouns[p.Kind]
	if noun == "" {
		noun = line(string(p.Kind))
	}
	s := count(p.Count, noun)
	if p.Kind == event.PastScan {
		var tools []string
		for _, t := range p.Tools {
			if n := toolName(t); !slices.Contains(tools, n) {
				tools = append(tools, n)
			}
		}
		if len(tools) > 0 {
			s += " (" + strings.Join(tools, ", ") + ")"
		}
	}
	return s
}

func pastList(ps []event.Past) string {
	var out []string
	for _, p := range ps {
		out = append(out, pastText(p))
	}
	return strings.Join(out, ", ")
}

// pastSection gives scans their own line and keeps the order things
// happened in.
func pastSection(ps []event.Past) string {
	var items []string
	var run []event.Past
	flush := func() {
		if len(run) > 0 {
			items = append(items, pastList(run))
		}
		run = nil
	}
	for _, p := range ps {
		if p.Kind == event.PastScan {
			flush()
			items = append(items, pastText(p))
			continue
		}
		run = append(run, p)
	}
	flush()
	return section("Previously", items...)
}

func problems(e *event.Event) []string {
	var out []string
	for l := range strings.SplitSeq(e.Summary, "\n") {
		if p, ok := strings.CutPrefix(l, "- "); ok {
			out = append(out, bullet+p)
		}
	}
	return out
}

// fixes turns the doctor's "[id]\nfix" blocks into "id: fix".
func fixes(details string) string {
	blocks := strings.Split(details, "\n\n")
	for i, b := range blocks {
		if id, fix, ok := strings.Cut(b, "]\n"); ok && strings.HasPrefix(id, "[") {
			blocks[i] = id[1:] + ": " + fix
		}
	}
	return strings.Join(blocks, "\n\n")
}

func join(facts ...string) string { return joinSep(factSep, facts...) }

func joinLines(lines []string) string { return joinSep("\n", lines...) }

func joinSep(sep string, parts ...string) string {
	return strings.Join(slices.DeleteFunc(slices.Clone(parts), func(s string) bool { return s == "" }), sep)
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// clockTime is t's time of day, with the date when it is not now's.
func clockTime(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if t.Format(time.DateOnly) == now.Format(time.DateOnly) {
		return t.Format("15:04")
	}
	return t.Format("01-02 15:04")
}

func took(d time.Duration) string {
	if d < time.Second {
		return "under 1s"
	}
	return duration(d.Round(time.Second))
}

// duration is d without the parts that are zero: 24h, 1h30m, 18s.
func duration(d time.Duration) string {
	s := d.Round(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func firstLine(s string) string { return firstOf(s, "\n") }

// firstOf is s up to the first sep.
func firstOf(s, sep string) string {
	first, _, _ := strings.Cut(s, sep)
	return first
}

func upperFirst(s string) string {
	if s == "" || s[0] >= utf8.RuneSelf {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
