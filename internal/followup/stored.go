package followup

import (
	"sort"
	"time"

	"github.com/romeq/netmore/internal/event"
)

// StoredEntries collects the timeline entries of one source's stored events,
// keeping each stored record's own granularity. A scan's alert and report
// are one entry, and so is a scan that continues another within gap
// (detection.session_idle, as the live watch counts them). Stores written
// before ssh_failures records existed fall back to the latest ssh_bruteforce
// snapshot of each burst.
func StoredEntries(events []*event.Event, gap time.Duration) []event.Entry {
	var out, scans []event.Entry
	byID := map[string]int{}
	hasFailures := false
	for _, ev := range events {
		hasFailures = hasFailures || ev.Kind == event.SSHFailures
	}
	brute := map[time.Time]event.Entry{}
	for _, ev := range events {
		if ev.Kind == event.SSHBruteforce && !hasFailures && ev.SSH != nil {
			f := ev.SSH
			since := f.Since
			if since.IsZero() {
				since = ev.Time
			}
			if cur, ok := brute[since]; !ok || f.Failures > cur.Count {
				brute[since] = event.Entry{Kind: event.EntrySSHFailures, First: since, Last: ev.Time, Count: f.Failures,
					Users: f.Users, Severity: ev.Severity}
			}
			continue
		}
		for _, e := range FromEvent(ev) {
			if e.Kind != event.EntryScan {
				out = append(out, e)
				continue
			}
			if i, ok := byID[e.ID]; ok && e.ID != "" {
				first := scans[i].First
				scans[i] = e
				if first.Before(e.First) {
					scans[i].First = first
				}
				continue
			}
			byID[e.ID] = len(scans)
			scans = append(scans, e)
		}
	}
	for _, e := range brute {
		out = append(out, e)
	}
	sort.SliceStable(scans, func(i, j int) bool { return scans[i].First.Before(scans[j].First) })
	for i, e := range scans {
		if n := len(out); i > 0 && n > 0 {
			prev := &out[n-1]
			if prev.Kind == event.EntryScan && !e.First.After(prev.Last.Add(gap)) {
				first := prev.First
				*prev = e
				prev.First = first
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// TallyAfterScan counts what a source did; like the live watch, only what
// came after its first scan counts.
func TallyAfterScan(entries []event.Entry) Tally {
	var start time.Time
	for _, e := range entries {
		if e.Kind == event.EntryScan && (start.IsZero() || e.First.Before(start)) {
			start = e.First
		}
	}
	var t Tally
	for _, e := range entries {
		if e.Kind != event.EntryScan && !start.IsZero() && e.Last.Before(start) {
			continue
		}
		t.Add(e)
	}
	return t
}

// History is what one source did, as its stored events tell it.
type History struct {
	Events []*event.Event // the source's events, in store order
	// Origin is the latest origin stored for the source, with Indexer set
	// when any of its events confirmed one; nil when none was stored.
	Origin  *event.Origin
	Indexer string
	Entries []event.Entry
	What    string // the verdict, a What* value
	Verdict string // its line, e.g. "came back and tried to log in"
}

// SourceHistory collects the events of src (an address as events store it)
// and says what it did.
func SourceHistory(events []*event.Event, src string, gap time.Duration) History {
	var h History
	var origin *event.Origin
	for _, ev := range events {
		if ev.Source != src {
			continue
		}
		h.Events = append(h.Events, ev)
		if ev.Origin != nil {
			origin = ev.Origin
			if ev.Origin.Indexer != "" {
				h.Indexer = ev.Origin.Indexer
			}
		}
		if ev.Followup != nil && ev.Followup.Indexer != "" {
			h.Indexer = ev.Followup.Indexer
		}
	}
	if origin != nil {
		o := *origin
		o.Indexer = h.Indexer
		h.Origin = &o
	}
	h.Entries = StoredEntries(h.Events, gap)
	h.What, h.Verdict = Verdict(TallyAfterScan(h.Entries), h.Indexer)
	return h
}
