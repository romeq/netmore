package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
)

const (
	maxRecent      = 200 // events listed on the index
	maxTopSources  = 10
	maxSameID      = 20  // records shown for one ID (a scan's alert and reports)
	maxSourceRows  = 500 // events listed for one source
	maxTimeline    = 300 // timeline entries shown for one source
	defaultWindow  = "24h"
	maxKindsInList = 3
)

// windows are the index's time windows, in the order the page lists them.
var windows = []struct {
	Name   string
	Label  string
	Phrase string
	D      time.Duration // 0: everything stored
}{
	{"1h", "1 hour", "in the last hour", time.Hour},
	{"24h", "24 hours", "in the last 24 hours", 24 * time.Hour},
	{"7d", "7 days", "in the last 7 days", 7 * 24 * time.Hour},
	{"30d", "30 days", "in the last 30 days", 30 * 24 * time.Hour},
	{"all", "All time", "in the whole store", 0},
}

// severityOptions are the index's minimum severities.
var severityOptions = []struct{ Value, Label string }{
	{"", "All"}, {"low", "Low+"}, {"medium", "Medium+"}, {"high", "High+"}, {"critical", "Critical"},
}

// idRe matches the IDs NetMore gives events: kind-base36 and scan IDs made
// of the source address with '.' and ':' replaced.
var idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// read calls fn for every stored event at or after since, at most readers
// requests at a time. A store that does not exist yet holds no events.
func (s *Server) read(ctx context.Context, since time.Time, fn func(*event.Event)) (found bool, err error) {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-s.sem }()
	err = event.ReadAllRotated(s.cfg.Store, since, fn)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// sourceAddr is src as a link target: an address without a zone, as events
// store sources.
func sourceAddr(src string) (string, bool) {
	a, err := netip.ParseAddr(src)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}

func sourceLink(src string) string {
	if a, ok := sourceAddr(src); ok {
		return "/sources/" + a
	}
	return ""
}

func eventLink(id string) string {
	if idRe.MatchString(id) {
		return "/events/" + id
	}
	return ""
}

// row is one event in a list. Link and SourceLink are empty when the stored
// value would not make a working link.
type row struct {
	When       stamp
	Severity   string
	Kind       string
	Source     string
	SourceLink string
	Where      string
	Title      string
	Link       string
	t          time.Time
}

func rowOf(e *event.Event, now time.Time) row {
	return row{When: stampOf(e.Time, now), Severity: e.Severity.String(), Kind: kindLabel(e.Kind), Source: e.Source,
		SourceLink: sourceLink(e.Source), Where: where(e.Origin), Title: e.Title, Link: eventLink(e.ID), t: e.Time}
}

// day is the rows of one local day, newest first.
type day struct {
	Day  string
	Rows []row
}

// byDay groups rows, newest first, by local day.
func byDay(rows []row, now time.Time) []day {
	var out []day
	for _, r := range rows {
		d := dayOf(r.t, now)
		if len(out) == 0 || out[len(out)-1].Day != d {
			out = append(out, day{Day: d})
		}
		out[len(out)-1].Rows = append(out[len(out)-1].Rows, r)
	}
	return out
}

// list is what the "events" template shows.
type list struct {
	Days       []day
	WithSource bool
}

type filter struct {
	Window   string
	Kind     string
	Severity string // minimum; empty for all
	since    time.Time
	min      event.Severity
}

// badFilter is a query the index refuses. Its text is a fixed sentence for
// the error page and never repeats the request.
type badFilter string

func (e badFilter) Error() string { return string(e) }

// one returns the single value of key, or an error for a repeated key.
func one(q url.Values, key string) (string, error) {
	v := q[key]
	if len(v) > 1 {
		return "", badFilter("The filter " + key + " is given more than once.")
	}
	if len(v) == 0 {
		return "", nil
	}
	return v[0], nil
}

func parseFilter(q url.Values, now time.Time) (filter, error) {
	f := filter{Window: defaultWindow}
	w, err := one(q, "since")
	if err != nil {
		return f, err
	}
	if w != "" {
		f.Window = w
	}
	known := false
	for _, x := range windows {
		if x.Name == f.Window {
			known = true
			if x.D > 0 {
				f.since = now.Add(-x.D)
			}
		}
	}
	if !known {
		return f, badFilter("Unknown time window.")
	}
	if f.Kind, err = one(q, "kind"); err != nil {
		return f, err
	}
	if f.Kind != "" && !knownKind(f.Kind) {
		return f, badFilter("Unknown event kind.")
	}
	if f.Severity, err = one(q, "severity"); err != nil {
		return f, err
	}
	if f.Severity != "" {
		if f.min, err = event.ParseSeverity(f.Severity); err != nil {
			return f, badFilter("Unknown severity.")
		}
		f.Severity = f.min.String()
	}
	return f, nil
}

func knownKind(k string) bool {
	for _, x := range event.Kinds {
		if string(x) == k {
			return true
		}
	}
	return false
}

// url is the index with this filter's window, kind and severity replaced.
func (f filter) url(window, kind, severity string) string {
	q := url.Values{}
	if window != defaultWindow {
		q.Set("since", window)
	}
	if kind != "" {
		q.Set("kind", kind)
	}
	if severity != "" {
		q.Set("severity", severity)
	}
	if len(q) == 0 {
		return "/"
	}
	return "/?" + q.Encode()
}

// option is one choice of a filter: a link to the index with it applied.
type option struct {
	Label  string
	N      int
	URL    string
	Active bool
}

// tile is one number of the overview; it filters the list to its kind.
type tile struct {
	Label    string
	Value    int
	Note     string
	URL      string
	Severity string // colours the note
	Active   bool
}

type sourceRow struct {
	Source     string
	SourceLink string
	Where      string
	N          int
	Kinds      string
	Last       stamp
}

type indexPage struct {
	page
	Filter       filter
	WindowPhrase string
	ListTitle    string
	Filtered     bool
	Windows      []option
	Severities   []option
	Kinds        []option
	ClearURL     string
	Tiles        []tile
	Chart        *chart
	NoStore      bool
	Store        string
	Hosts        string
	Total        int
	Shown        int
	List         list
	Sources      []sourceRow
	Wider        []option // larger windows, offered when this one is empty
}

// tally is what the overview counts in the window, whatever the kind filter.
type tally struct {
	kinds      map[event.Kind]int
	scans      map[string]bool
	scanners   map[string]bool
	logins     int
	badLogins  int
	failures   int
	failedFrom map[string]bool
}

func (t *tally) add(e *event.Event) {
	t.kinds[e.Kind]++
	switch e.Kind {
	case event.ScanAlert, event.ScanReport:
		t.scans[e.ID] = true
		t.scanners[e.Source] = true
	case event.SSHLogin:
		t.logins++
		if e.Severity >= event.High {
			t.badLogins++
		}
	case event.SSHFailures:
		if e.Followup != nil {
			for _, x := range e.Followup.Entries {
				if x.Kind == event.EntrySSHFailures {
					t.failures += x.Count
				}
			}
		}
		t.failedFrom[e.Source] = true
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	f, err := parseFilter(r.URL.Query(), now)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err.Error())
		return
	}
	p := indexPage{page: s.page("Events"), Filter: f, Store: s.cfg.Store, ClearURL: f.url(f.Window, "", "")}
	p.Nav = "events"
	t := tally{kinds: map[event.Kind]int{}, scans: map[string]bool{}, scanners: map[string]bool{}, failedFrom: map[string]bool{}}
	fine := time.Hour
	for _, x := range windows {
		if x.Name == f.Window {
			p.WindowPhrase = x.Phrase
			if x.D > 0 {
				fine = bucketFor(x.D)
			}
		}
	}
	act := newActivity(fine, now)
	type src struct {
		n     int
		kinds map[string]int
		last  time.Time
		where string
	}
	sources := map[string]*src{}
	hosts := map[string]bool{}
	var first time.Time
	var rows []row
	found, err := s.read(r.Context(), f.since, func(e *event.Event) {
		if e.Severity < f.min {
			return
		}
		t.add(e)
		if f.Kind != "" && string(e.Kind) != f.Kind {
			return
		}
		p.Total++
		act.add(e.Time, e.Severity)
		if first.IsZero() || e.Time.Before(first) {
			first = e.Time
		}
		if e.Host != "" {
			hosts[e.Host] = true
		}
		if e.Source != "" && e.Kind != event.Ban && e.Kind != event.SSHLogout {
			x := sources[e.Source]
			if x == nil {
				x = &src{kinds: map[string]int{}}
				sources[e.Source] = x
			}
			x.n++
			x.kinds[kindLabel(e.Kind)]++
			x.last = e.Time
			if w := where(e.Origin); w != "" {
				x.where = w
			}
		}
		rows = append(rows, rowOf(e, now))
		if len(rows) >= 2*maxRecent {
			rows = append(rows[:0], rows[len(rows)-maxRecent:]...)
		}
	})
	if err != nil {
		s.failRead(w, err)
		return
	}
	p.NoStore = !found
	p.Filtered = f.Kind != "" || f.Severity != ""
	p.ListTitle = "Latest events"
	if f.Kind != "" {
		p.ListTitle = kindLabel(event.Kind(f.Kind))
	}

	for _, x := range windows {
		p.Windows = append(p.Windows, option{Label: x.Label, URL: f.url(x.Name, f.Kind, f.Severity), Active: x.Name == f.Window})
	}
	for _, x := range severityOptions {
		p.Severities = append(p.Severities, option{Label: x.Label, URL: f.url(f.Window, f.Kind, x.Value), Active: x.Value == f.Severity})
	}
	all := 0
	for _, n := range t.kinds {
		all += n
	}
	p.Kinds = append(p.Kinds, option{Label: "All kinds", N: all, URL: f.url(f.Window, "", f.Severity), Active: f.Kind == ""})
	for _, k := range event.Kinds {
		if t.kinds[k] > 0 || string(k) == f.Kind {
			p.Kinds = append(p.Kinds, option{Label: kindLabel(k), N: t.kinds[k], URL: f.url(f.Window, string(k), f.Severity),
				Active: string(k) == f.Kind})
		}
	}
	sort.SliceStable(p.Kinds[1:], func(i, j int) bool { return p.Kinds[1+i].N > p.Kinds[1+j].N })

	tileFor := func(label string, n int, note string, k event.Kind, sev string) tile {
		return tile{Label: label, Value: n, Note: note, URL: f.url(f.Window, string(k), f.Severity), Severity: sev,
			Active: f.Kind == string(k)}
	}
	scanNote := ""
	if len(t.scanners) > 0 {
		scanNote = "from " + plural(len(t.scanners), "address", "addresses")
	}
	loginNote, loginSev := "", ""
	if t.badLogins > 0 {
		loginNote, loginSev = fmt.Sprintf("%d high or critical", t.badLogins), "critical"
	} else if t.logins > 0 {
		loginNote = "all expected"
	}
	failNote := ""
	if len(t.failedFrom) > 0 {
		failNote = "from " + plural(len(t.failedFrom), "address", "addresses")
	}
	p.Tiles = []tile{
		tileFor("Scans", len(t.scans), scanNote, event.ScanReport, ""),
		tileFor("SSH logins", t.logins, loginNote, event.SSHLogin, loginSev),
		tileFor("Failed SSH logins", t.failures, failNote, event.SSHFailures, ""),
		tileFor("Scanners came back", t.kinds[event.ScanReturn], "", event.ScanReturn, ""),
		tileFor("Bans", t.kinds[event.Ban], "", event.Ban, ""),
	}
	if n := t.kinds[event.SetupWarning]; n > 0 {
		p.Tiles = append(p.Tiles, tileFor("Setup warnings", n, "NetMore needs attention", event.SetupWarning, "medium"))
	}

	from := f.since
	if from.IsZero() && !first.IsZero() {
		from = first
		if size := bucketFor(now.Sub(first)); size != act.size {
			act = act.regroup(size)
		}
	}
	if !from.IsZero() {
		p.Chart = act.chart(from, now, now)
	}

	var hs []string
	for h := range hosts {
		hs = append(hs, h)
	}
	sort.Strings(hs)
	p.Hosts = strings.Join(hs, ", ")

	counts := map[string]int{}
	for k, x := range sources {
		counts[k] = x.n
	}
	for _, c := range top(counts, maxTopSources) {
		x := sources[c.Name]
		var ks []string
		for _, k := range top(x.kinds, maxKindsInList) {
			ks = append(ks, k.Name)
		}
		p.Sources = append(p.Sources, sourceRow{Source: c.Name, SourceLink: sourceLink(c.Name), Where: x.where, N: x.n,
			Kinds: strings.Join(ks, ", "), Last: stampOf(x.last, now)})
	}

	// Stored order is time order; newest first.
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].t.After(rows[j].t) })
	if len(rows) > maxRecent {
		rows = rows[:maxRecent]
	}
	p.Shown = len(rows)
	p.List = list{Days: byDay(rows, now), WithSource: true}
	if p.Total == 0 && f.Kind == "" && f.Severity == "" {
		wider := false
		for _, x := range windows {
			if wider {
				p.Wider = append(p.Wider, option{Label: x.Label, URL: f.url(x.Name, "", "")})
			}
			wider = wider || x.Name == f.Window
		}
	}
	s.render(w, http.StatusOK, "index.html", p)
}

// record is one stored event on its page.
type record struct {
	When         stamp
	Severity     string
	Kind         string
	Title        string
	Host         string
	Source       string
	SourceLink   string
	Summary      string
	Details      string
	DetailsLabel string
	Origin       []fact
	Actions      []string
	Ban          *banView
	Scan         []fact
	Techniques   []string
	Exposed      []string
	SSH          []fact
}

type banView struct {
	State    string
	Class    string
	Reason   string
	Backends []string
}

var banStates = map[event.BanState]struct{ Label, Class string }{
	event.BanDone:    {"Banned", "ok"},
	event.BanActive:  {"Already banned", "ok"},
	event.BanPending: {"Ban pending", "pending"},
	event.BanSkipped: {"Not banned", "none"},
	event.BanFailed:  {"Ban failed", "failed"},
}

func banOf(b *event.BanOutcome) *banView {
	if b == nil {
		return nil
	}
	v := &banView{State: string(b.State), Class: "none", Reason: b.Reason}
	if s, ok := banStates[b.State]; ok {
		v.State, v.Class = s.Label, s.Class
	}
	for _, be := range b.Backends {
		s := be.Name
		switch {
		case be.Err != "":
			s += ": failed, " + be.Err
		case be.Exempt != "":
			s += ": never bans it, " + be.Exempt
		default:
			if be.Duration > 0 {
				s += " for " + duration(be.Duration)
			}
			if be.Net != "" {
				s += ", with " + be.Net
			}
			if be.Note != "" {
				s += " (" + be.Note + ")"
			}
		}
		v.Backends = append(v.Backends, s)
	}
	if b.NetReason != "" {
		v.Backends = append(v.Backends, "Network not banned: "+b.NetReason)
	}
	return v
}

func recordOf(e *event.Event, now time.Time) record {
	rec := record{When: stampOf(e.Time, now), Severity: e.Severity.String(), Kind: kindLabel(e.Kind), Title: e.Title,
		Host: e.Host, Source: e.Source, SourceLink: sourceLink(e.Source), Summary: e.Summary, Details: e.Details,
		DetailsLabel: "Details", Origin: originFacts(e.Origin), Actions: e.Actions, Ban: banOf(e.Ban)}
	if sc := e.Scan; sc != nil {
		rec.DetailsLabel = "What the scanner saw"
		add := func(label, v string) {
			if v != "" {
				rec.Scan = append(rec.Scan, fact{Label: label, Value: v, Mono: label == "Command"})
			}
		}
		add("Tool", sc.Tool)
		add("Command", sc.Command)
		if sc.PortsProbed > 0 {
			add("Ports probed", fmt.Sprint(sc.PortsProbed))
		}
		if !sc.Start.IsZero() && sc.End.After(sc.Start) {
			add("Duration", duration(sc.End.Sub(sc.Start)))
		}
		add("Timing", sc.Timing)
		if sc.Handshake {
			add("Source address", "proven: it completed a TCP handshake")
		} else {
			add("Source address", "unproven: raw probes can carry any address")
		}
		rec.Techniques = sc.TechniqueNames()
		rec.Exposed = sc.Exposed()
	}
	if f := e.SSH; f != nil {
		add := func(label, v string) {
			if v != "" {
				rec.SSH = append(rec.SSH, fact{Label: label, Value: v, Mono: label == "Key"})
			}
		}
		add("User", f.Entry.User)
		add("Method", f.Entry.Method)
		add("Key", f.Entry.Key)
		if f.Failures > 0 {
			add("Failed logins", fmt.Sprint(f.Failures))
		}
		add("Users tried", countsText(f.Users, 8))
	}
	return rec
}

type eventPage struct {
	page
	Latest  record
	Earlier []record
}

func (s *Server) event(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !idRe.MatchString(id) {
		s.fail(w, http.StatusNotFound, "No such event.")
		return
	}
	var matches []*event.Event
	_, err := s.read(r.Context(), time.Time{}, func(e *event.Event) {
		if e.ID != id {
			return
		}
		matches = append(matches, e)
		if len(matches) > maxSameID {
			matches = matches[1:]
		}
	})
	if err != nil {
		s.failRead(w, err)
		return
	}
	if len(matches) == 0 {
		s.fail(w, http.StatusNotFound, "No such event.")
		return
	}
	now := s.now()
	latest := matches[len(matches)-1]
	p := eventPage{page: s.page(latest.Title), Latest: recordOf(latest, now)}
	for i := len(matches) - 2; i >= 0; i-- {
		p.Earlier = append(p.Earlier, recordOf(matches[i], now))
	}
	s.render(w, http.StatusOK, "event.html", p)
}

type reconstruction struct {
	When  stamp
	Title string
	Link  string
	Text  string
}

type entryView struct {
	When     stamp
	Label    string
	Text     string
	Severity string
}

type sourcePage struct {
	page
	Addr         string
	Where        string
	Origin       []fact
	Verdict      string
	VerdictClass string
	Stats        []fact
	Timeline     []entryView
	TimelineCut  int
	Recon        *reconstruction
	List         list
	Total        int
	Shown        int
}

func (s *Server) source(w http.ResponseWriter, r *http.Request) {
	src, ok := sourceAddr(r.PathValue("addr"))
	if !ok {
		s.fail(w, http.StatusNotFound, "Not an address.")
		return
	}
	var mine []*event.Event
	var latest *event.Event
	_, err := s.read(r.Context(), time.Time{}, func(e *event.Event) {
		if e.Source != src {
			return
		}
		// Only the latest reconstruction is shown; keep no other details.
		if e.Kind == event.ScanReport && e.Details != "" {
			if latest != nil {
				latest.Details = ""
			}
			latest = e
		} else {
			e.Details = ""
		}
		mine = append(mine, e)
	})
	if err != nil {
		s.failRead(w, err)
		return
	}
	h := followup.SourceHistory(mine, src, s.cfg.SessionIdle)
	if len(h.Events) == 0 {
		s.fail(w, http.StatusNotFound, "No stored event from this address.")
		return
	}
	now := s.now()
	p := sourcePage{page: s.page(src), Addr: src, Verdict: h.Verdict, Total: len(h.Events),
		VerdictClass: verdictSeverity[h.What].String(), Origin: originFacts(h.Origin), Where: where(h.Origin)}

	firstSeen, lastSeen := h.Events[0].Time, h.Events[0].Time
	scans := map[string]bool{}
	failures, logins, bans := 0, 0, 0
	for _, e := range h.Events {
		if e.Time.Before(firstSeen) {
			firstSeen = e.Time
		}
		if e.Time.After(lastSeen) {
			lastSeen = e.Time
		}
		switch e.Kind {
		case event.ScanAlert, event.ScanReport:
			scans[e.ID] = true
		case event.Ban:
			bans++
		}
	}
	for _, x := range h.Entries {
		switch x.Kind {
		case event.EntrySSHFailures:
			failures += x.Count
		case event.EntrySSHLogin:
			logins++
		}
	}
	p.Stats = []fact{
		{Label: "First seen", Value: stampOf(firstSeen, now).Rel},
		{Label: "Last seen", Value: stampOf(lastSeen, now).Rel},
		{Label: "Scans", Value: fmt.Sprint(len(scans))},
		{Label: "Failed SSH logins", Value: fmt.Sprint(failures)},
		{Label: "SSH logins", Value: fmt.Sprint(logins)},
		{Label: "Bans", Value: fmt.Sprint(bans)},
	}

	entries := followup.Sorted(h.Entries)
	if n := len(entries) - maxTimeline; n > 0 {
		p.TimelineCut, entries = n, entries[n:]
	}
	for _, x := range entries {
		ev := entryView{When: stampOf(x.First, now), Label: followup.Label(x), Text: followup.Line(x), Severity: x.Severity.String()}
		ev.When.Text = x.First.Local().Format("2 Jan 15:04:05")
		p.Timeline = append(p.Timeline, ev)
	}
	if latest != nil {
		p.Recon = &reconstruction{When: stampOf(latest.Time, now), Title: latest.Title, Link: eventLink(latest.ID),
			Text: latest.Details}
	}
	var rows []row
	for i := len(h.Events) - 1; i >= 0 && len(rows) < maxSourceRows; i-- {
		rows = append(rows, rowOf(h.Events[i], now))
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].t.After(rows[j].t) })
	p.Shown = len(rows)
	p.List = list{Days: byDay(rows, now)}
	s.render(w, http.StatusOK, "source.html", p)
}
