// Package followup records what an address does after it scanned the host
// and turns that into a timeline with a verdict: did the scanner come back to
// try something, or did it scan and leave?
package followup

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

const maxSamples = 10

// Recorded reports whether entries of kind k are stored only through
// scan_followup / ssh_failures records; scans, logins and bans have their
// own events.
func Recorded(k event.EntryKind) bool {
	switch k {
	case event.EntryScan, event.EntrySSHLogin, event.EntrySSHProbe, event.EntryBan:
		return false
	}
	return true
}

// Countable reports whether entries of kind k are the address's own
// activity. NetMore's bans and SSH probes are shown but not counted.
func Countable(k event.EntryKind) bool { return k != event.EntryBan && k != event.EntrySSHProbe }

// Trying reports whether entries of kind k mean the address came back to try
// something: an SSH login attempt, or traffic a service on this host answered
// with data.
func Trying(k event.EntryKind) bool {
	switch k {
	case event.EntrySSHFailures, event.EntrySSHLogin, event.EntryData, event.EntryUDP:
		return true
	}
	return false
}

// Packet reports whether entries of kind k come from packet capture.
func Packet(k event.EntryKind) bool {
	switch k {
	case event.EntryData, event.EntryConnect, event.EntryRefused, event.EntrySSHConn,
		event.EntryUDP, event.EntryUDPNoReply, event.EntryNoReply:
		return true
	}
	return false
}

// ScanEntry is the timeline entry for a scan report (or its early alert).
func ScanEntry(r *scan.Report, sev event.Severity) event.Entry {
	var flags []string
	for _, t := range r.Techniques {
		flags = append(flags, t.Flag)
	}
	if r.VersionScan {
		flags = append(flags, "-sV")
	}
	if r.OSDetection != nil {
		flags = append(flags, "-O")
	}
	if r.DefaultScripts || len(r.ScriptProbes) > 0 {
		flags = append(flags, "-sC")
	}
	text := strings.Join(flags, " ")
	if text == "" {
		text = "probing"
	}
	if r.PortsProbed > 0 {
		text += fmt.Sprintf(", %d ports", r.PortsProbed)
	}
	var open []string
	for _, t := range r.Targets {
		for _, p := range t.Ports {
			if p.State == "open" {
				open = append(open, fmt.Sprintf("%d/%s %s", p.Port, p.Proto, p.Service))
			}
		}
	}
	if len(open) > 8 {
		open = append(open[:8], fmt.Sprintf("+%d more", len(open)-8))
	}
	if len(open) > 0 {
		text += "; saw " + strings.Join(open, ", ")
	}
	return event.Entry{Kind: event.EntryScan, ID: r.ID, First: r.Start, Last: r.End, Count: 1, Text: text, Tool: r.Tool, Severity: sev}
}

// LoginEntry is the timeline entry for a successful SSH login. It is at least
// medium: a watched scanner that gets in must not rank below its failures.
func LoginEntry(f sshmon.Finding, sev event.Severity) event.Entry {
	en := f.Entry
	text := "login: " + en.User
	if en.Method != "" {
		text += " (" + en.Method + ")"
	}
	return event.Entry{Kind: event.EntrySSHLogin, First: en.Time, Last: en.Time, Count: 1, Text: text, Severity: max(sev, event.Medium)}
}

// BanEntry is the timeline entry for a ban NetMore issued.
func BanEntry(at time.Time, text string) event.Entry {
	return event.Entry{Kind: event.EntryBan, First: at, Last: at, Count: 1, Text: text, Severity: event.Info}
}

// FailureEntry is n failed SSH authentications as user with method.
func FailureEntry(at time.Time, user, method string, n int) event.Entry {
	e := event.Entry{Kind: event.EntrySSHFailures, First: at, Last: at, Count: n, Severity: event.Medium,
		Users: map[string]int{user: n}}
	if method != "" {
		e.Methods = map[string]int{method: n}
	}
	return e
}

// ProbeEntry is the timeline entry for an SSH probe.
func ProbeEntry(f sshmon.Finding) event.Entry {
	what := f.Entry.Detail
	if what == "" {
		what = strings.ReplaceAll(string(f.Entry.Type), "_", " ")
	}
	return event.Entry{Kind: event.EntrySSHProbe, First: f.Entry.Time, Last: f.Entry.Time, Count: 1, Samples: []string{what}, Severity: event.Low}
}

// FromEvent returns the timeline entries a stored event stands for.
func FromEvent(ev *event.Event) []event.Entry {
	switch ev.Kind {
	case event.ScanReport, event.ScanAlert:
		if ev.Scan != nil {
			return []event.Entry{ScanEntry(ev.Scan, ev.Severity)}
		}
	case event.SSHLogin:
		if ev.SSH != nil {
			return []event.Entry{LoginEntry(*ev.SSH, ev.Severity)}
		}
	case event.SSHProbe:
		if ev.SSH != nil {
			return []event.Entry{ProbeEntry(*ev.SSH)}
		}
	case event.Ban:
		text := "banned"
		for line := range strings.SplitSeq(ev.Summary, "\n") {
			if v, ok := strings.CutPrefix(line, "Via: "); ok {
				text = "banned via " + v
			}
		}
		return []event.Entry{BanEntry(ev.Time, text)}
	case event.ScanFollowup, event.SSHFailures:
		if ev.Followup != nil {
			return ev.Followup.Entries
		}
	}
	return nil
}

type batchKey struct {
	kind    event.EntryKind
	proto   string
	port    uint16
	blocked bool
	id      string
	seq     int
	rest    bool
}

// maxBatch bounds the entries of a Batch: a scanner chooses its ports, and a
// day can pass between two verdict updates.
const maxBatch = 256

// Batch aggregates entries per kind and port (scans per scan ID; logins and
// bans stay separate). Past maxBatch, further ones of a kind become one.
type Batch struct {
	threshold int
	seq       int
	m         map[batchKey]*event.Entry
}

func NewBatch(bruteThreshold int) *Batch {
	return &Batch{threshold: bruteThreshold, m: map[batchKey]*event.Entry{}}
}

func (b *Batch) key(e event.Entry) batchKey {
	switch e.Kind {
	case event.EntryScan:
		return batchKey{kind: e.Kind, id: e.ID}
	case event.EntrySSHLogin, event.EntryBan:
		b.seq++
		return batchKey{kind: e.Kind, seq: b.seq}
	}
	return batchKey{kind: e.Kind, proto: e.Proto, port: e.Port, blocked: e.Blocked}
}

func (b *Batch) Add(e event.Entry) {
	k := b.key(e)
	cur := b.m[k]
	if cur == nil && len(b.m) >= maxBatch {
		k = batchKey{kind: e.Kind, proto: e.Proto, blocked: e.Blocked, rest: true}
		cur, e.Port = b.m[k], 0
	}
	if cur == nil {
		c := e
		c.Users = copyCounts(e.Users)
		c.Methods = copyCounts(e.Methods)
		c.Samples = nil
		addSamples(&c, e.Samples)
		b.m[k] = &c
		b.escalate(&c)
		return
	}
	if e.Kind == event.EntryScan && !k.rest {
		first := cur.First
		*cur = e
		if first.Before(cur.First) {
			cur.First = first
		}
		return
	}
	cur.Count += e.Count
	if e.First.Before(cur.First) {
		cur.First = e.First
	}
	if e.Last.After(cur.Last) {
		cur.Last = e.Last
	}
	cur.Users = addCounts(cur.Users, e.Users)
	cur.Methods = addCounts(cur.Methods, e.Methods)
	addSamples(cur, e.Samples)
	cur.Severity = max(cur.Severity, e.Severity)
	b.escalate(cur)
}

func (b *Batch) escalate(e *event.Entry) {
	if e.Kind == event.EntrySSHFailures && b.threshold > 0 && e.Count >= b.threshold {
		e.Severity = max(e.Severity, event.High)
	}
}

// Entries returns the aggregated entries, oldest first.
func (b *Batch) Entries() []event.Entry {
	out := make([]event.Entry, 0, len(b.m))
	for _, e := range b.m {
		out = append(out, *e)
	}
	sortEntries(out)
	return out
}

func (b *Batch) Len() int { return len(b.m) }

// DropSince removes the entries that started at or after t, except those keep
// reports true for.
func (b *Batch) DropSince(t time.Time, keep func(event.Entry) bool) {
	for k, e := range b.m {
		if !e.First.Before(t) && (keep == nil || !keep(*e)) {
			delete(b.m, k)
		}
	}
}

func sortEntries(es []event.Entry) {
	sort.SliceStable(es, func(i, j int) bool {
		a, c := es[i], es[j]
		if !a.First.Equal(c.First) {
			return a.First.Before(c.First)
		}
		if a.Kind != c.Kind {
			return a.Kind < c.Kind
		}
		return a.Port < c.Port
	})
}

func addSamples(e *event.Entry, samples []string) {
	for _, s := range samples {
		if len(e.Samples) >= maxSamples {
			return
		}
		if s != "" && !slices.Contains(e.Samples, s) {
			e.Samples = append(e.Samples, s)
		}
	}
}

func copyCounts(m map[string]int) map[string]int {
	if m == nil {
		return nil
	}
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// addCounts adds src to dst; at most 256 distinct keys are kept.
func addCounts(dst, src map[string]int) map[string]int {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = map[string]int{}
	}
	for k, v := range src {
		if _, ok := dst[k]; ok || len(dst) < 256 {
			dst[k] += v
		}
	}
	return dst
}
