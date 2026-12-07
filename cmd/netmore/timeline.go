package main

import (
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
)

// printTimeline prints what ip did, oldest first, with a verdict, followed by
// the latest scan reconstruction (every one with all).
func printTimeline(w io.Writer, events []*event.Event, ip netip.Addr, all bool, gap time.Duration) error {
	src := ip.Unmap().String()
	h := followup.SourceHistory(events, src, gap)
	if len(h.Events) == 0 {
		return fmt.Errorf("no stored event matches %s", src)
	}
	head := src
	if h.Origin != nil {
		head = h.Origin.String()
	}
	fmt.Fprintf(w, "%s\nVerdict: %s\n", event.SafeText(head), event.SafeText(h.Verdict))
	if len(h.Entries) > 0 {
		fmt.Fprintf(w, "\n%s\n", event.SafeText(followup.Timeline(h.Entries, nil)))
	}
	var recon []*event.Event
	for _, ev := range h.Events {
		if ev.Kind == event.ScanReport && ev.Details != "" {
			recon = append(recon, ev)
		}
	}
	if !all && len(recon) > 1 {
		recon = recon[len(recon)-1:]
	}
	for _, ev := range recon {
		fmt.Fprintf(w, "\n== %s %s\n%s\n", ev.Time.Local().Format("2006-01-02 15:04:05"), event.SafeText(ev.Title), event.SafeText(ev.Details))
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
		t := followup.TallyAfterScan(followup.StoredEntries(evs, gap))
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
