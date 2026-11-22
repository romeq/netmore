package main

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
)

// timelineEntries collects the timeline entries of one source's events,
// keeping each stored record's own granularity. A scan's alert and report
// are one entry, and so is a scan that continues another within gap
// (detection.session_idle, as the live watch counts them). Stores written
// before ssh_failures records existed fall back to the latest ssh_bruteforce
// snapshot of each burst.
func timelineEntries(events []*event.Event, gap time.Duration) []event.Entry {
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
		for _, e := range followup.FromEvent(ev) {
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

// tallyOf counts what a source did; like the live watch, only what came
// after its first scan counts.
func tallyOf(entries []event.Entry) followup.Tally {
	var start time.Time
	for _, e := range entries {
		if e.Kind == event.EntryScan && (start.IsZero() || e.First.Before(start)) {
			start = e.First
		}
	}
	var t followup.Tally
	for _, e := range entries {
		if e.Kind != event.EntryScan && !start.IsZero() && e.Last.Before(start) {
			continue
		}
		t.Add(e)
	}
	return t
}

// printTimeline prints what ip did, oldest first, with a verdict, followed by
// the latest scan reconstruction (every one with all).
func printTimeline(w io.Writer, events []*event.Event, ip netip.Addr, all bool, gap time.Duration) error {
	src := ip.Unmap().String()
	var mine []*event.Event
	var origin *event.Origin
	indexer := ""
	for _, ev := range events {
		if ev.Source != src {
			continue
		}
		mine = append(mine, ev)
		if ev.Origin != nil {
			origin = ev.Origin
			if ev.Origin.Indexer != "" {
				indexer = ev.Origin.Indexer
			}
		}
		if ev.Followup != nil && ev.Followup.Indexer != "" {
			indexer = ev.Followup.Indexer
		}
	}
	if len(mine) == 0 {
		return fmt.Errorf("no stored event matches %s", src)
	}
	entries := timelineEntries(mine, gap)
	_, line := followup.Verdict(tallyOf(entries), indexer)
	head := src
	if origin != nil {
		o := *origin
		o.Indexer = indexer
		head = o.String()
	}
	fmt.Fprintf(w, "%s\nVerdict: %s\n", termSafe(head), termSafe(line))
	if len(entries) > 0 {
		fmt.Fprintf(w, "\n%s\n", termSafe(followup.Timeline(entries, nil)))
	}
	var recon []*event.Event
	for _, ev := range mine {
		if ev.Kind == event.ScanReport && ev.Details != "" {
			recon = append(recon, ev)
		}
	}
	if !all && len(recon) > 1 {
		recon = recon[len(recon)-1:]
	}
	for _, ev := range recon {
		fmt.Fprintf(w, "\n== %s %s\n%s\n", ev.Time.Local().Format("2006-01-02 15:04:05"), termSafe(ev.Title), termSafe(ev.Details))
	}
	return nil
}

// scannerCounts counts the sources that scanned by verdict (followup.What*
// keys), plus "indexer" for the known indexers among them.
func scannerCounts(events []*event.Event, gap time.Duration) map[string]int {
	bySource := map[string][]*event.Event{}
	var order []string
	for _, ev := range events {
		if ev.Source == "" {
			continue
		}
		if bySource[ev.Source] == nil {
			order = append(order, ev.Source)
		}
		bySource[ev.Source] = append(bySource[ev.Source], ev)
	}
	out := map[string]int{}
	for _, src := range order {
		evs := bySource[src]
		t := tallyOf(timelineEntries(evs, gap))
		if t.Scans == 0 {
			continue
		}
		what, _ := followup.Verdict(t, "")
		out[what]++
		for _, ev := range evs {
			if ev.Origin != nil && ev.Origin.Indexer != "" || ev.Followup != nil && ev.Followup.Indexer != "" {
				out["indexer"]++
				break
			}
		}
	}
	return out
}

// usersTried sums the user names of ssh_failures records; sources without
// any (stores from before them) fall back to the per-user maximum over their
// cumulative ssh_bruteforce snapshots, so the two are never added together.
func usersTried(events []*event.Event) counter {
	fails := map[string]counter{}
	brute := map[string]counter{}
	for _, ev := range events {
		switch {
		case ev.Kind == event.SSHFailures && ev.Followup != nil:
			if fails[ev.Source] == nil {
				fails[ev.Source] = counter{}
			}
			for _, e := range ev.Followup.Entries {
				for u, n := range e.Users {
					fails[ev.Source][u] += n
				}
			}
		case ev.Kind == event.SSHBruteforce && ev.SSH != nil:
			if brute[ev.Source] == nil {
				brute[ev.Source] = counter{}
			}
			for u, n := range ev.SSH.Users {
				brute[ev.Source][u] = max(brute[ev.Source][u], n)
			}
		}
	}
	out := counter{}
	for src, c := range brute {
		if fails[src] != nil {
			continue
		}
		for u, n := range c {
			out[u] += n
		}
	}
	for _, c := range fails {
		for u, n := range c {
			out[u] += n
		}
	}
	return out
}
