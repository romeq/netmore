package followup

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
)

const (
	// maxPast bounds the groups a watch remembers; it must exceed the number
	// of past kinds, so that two of one kind can always be merged.
	maxPast      = 16
	maxPastTools = 5
)

// PastKindOf maps a timeline entry to what it counts as in an address's
// past. NetMore's own bans are not the address's doing.
func PastKindOf(e event.Entry) (event.PastKind, bool) {
	switch e.Kind {
	case event.EntryScan:
		return event.PastScan, true
	case event.EntrySSHFailures:
		return event.PastSSHFailure, true
	case event.EntrySSHLogin:
		return event.PastSSHLogin, true
	case event.EntrySSHProbe:
		return event.PastSSHProbe, true
	case event.EntrySSHConn:
		return event.PastSSHConn, true
	case event.EntryData:
		if len(e.Samples) > 0 && strings.Contains(e.Samples[0], " HTTP/") {
			return event.PastHTTP, true
		}
		return event.PastConn, true
	case event.EntryConnect:
		return event.PastConn, true
	case event.EntryRefused:
		return event.PastRefused, true
	case event.EntryUDP, event.EntryUDPNoReply:
		return event.PastUDP, true
	case event.EntryNoReply:
		if e.Blocked {
			return event.PastBlocked, true
		}
		return event.PastNoReply, true
	}
	return "", false
}

func pastOfEntry(e event.Entry) (event.Past, bool) {
	k, ok := PastKindOf(e)
	p := event.Past{Kind: k, Count: e.Count, First: e.First, Last: e.Last}
	if e.Kind == event.EntryScan && e.Tool != "" {
		p.Tools = []string{e.Tool}
	}
	return p, ok
}

// Summarize counts entries by kind, in the order each was first seen.
func Summarize(entries []event.Entry) []event.Past {
	var ps []event.Past
	for _, e := range entries {
		if p, ok := pastOfEntry(e); ok {
			ps = append(ps, p)
		}
	}
	return mergePast(ps)
}

// mergePast merges the groups of each kind, oldest first.
func mergePast(ps []event.Past) []event.Past {
	sorted := slices.Clone(ps)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].First.Before(sorted[j].First) })
	var out []event.Past
	at := map[event.PastKind]int{}
	for _, p := range sorted {
		i, ok := at[p.Kind]
		if !ok {
			at[p.Kind] = len(out)
			p.Tools = slices.Clone(p.Tools)
			out = append(out, p)
			continue
		}
		joinPast(&out[i], p)
	}
	return out
}

func joinPast(dst *event.Past, p event.Past) {
	dst.Count += p.Count
	if p.First.Before(dst.First) {
		dst.First = p.First
	}
	if p.Last.After(dst.Last) {
		dst.Last = p.Last
	}
	for _, t := range p.Tools {
		if len(dst.Tools) < maxPastTools && !slices.Contains(dst.Tools, t) {
			dst.Tools = append(dst.Tools, t)
		}
	}
}

// addPast remembers p. Groups of one kind closer together than gap become
// one; scans stay apart.
func (wt *watch) addPast(p event.Past, gap time.Duration) {
	if p.Kind != event.PastScan {
		for i := range wt.past {
			g := &wt.past[i]
			if g.Kind == p.Kind && p.First.Sub(g.Last) < gap && g.First.Sub(p.Last) < gap {
				joinPast(g, p)
				return
			}
		}
	}
	wt.past = append(wt.past, p)
	if len(wt.past) > maxPast {
		wt.mergeOldestPast()
	}
}

func (wt *watch) mergeOldestPast() {
	sort.SliceStable(wt.past, func(i, j int) bool { return wt.past[i].First.Before(wt.past[j].First) })
	first := map[event.PastKind]int{}
	for i, p := range wt.past {
		if j, ok := first[p.Kind]; ok {
			wt.past[j].Tools = slices.Clone(wt.past[j].Tools)
			joinPast(&wt.past[j], p)
			wt.past = slices.Delete(wt.past, i, i+1)
			return
		}
		first[p.Kind] = i
	}
}

// dropScanned forgets what turned out to be part of a scan: packet-side
// groups since it began and SSH probes while it ran.
func (wt *watch) dropScanned(sc event.Entry) {
	wt.past = slices.DeleteFunc(wt.past, func(p event.Past) bool {
		switch p.Kind {
		case event.PastScan, event.PastSSHFailure, event.PastSSHLogin:
			return false
		case event.PastSSHProbe:
			return !p.First.Before(sc.First) && !p.First.After(sc.Last)
		}
		return !p.First.Before(sc.First)
	})
}

// Past is what a watched address did before t, oldest first.
func (w *Watcher) Past(addr netip.Addr, t time.Time) []event.Past {
	wt := w.watches[addr.Unmap()]
	if wt == nil {
		return nil
	}
	var ps []event.Past
	for _, p := range wt.past {
		if p.First.Before(t) {
			ps = append(ps, p)
		}
	}
	if last, ok := pastOfEntry(wt.lastScan); ok && last.First.Before(t) {
		ps = append(ps, last)
	}
	return mergePast(ps)
}

// PastBeforeScan is what a watched address did before its latest scan began.
func (w *Watcher) PastBeforeScan(addr netip.Addr) []event.Past {
	wt := w.watches[addr.Unmap()]
	if wt == nil {
		return nil
	}
	return w.Past(addr, wt.lastScan.First)
}
