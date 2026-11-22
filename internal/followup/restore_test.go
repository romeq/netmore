package followup

import (
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
)

func reportEvent(at time.Time) *event.Event {
	return &event.Event{Kind: event.ScanReport, Time: at, Source: scanner.String(), Severity: event.Medium,
		Scan: &scan.Report{ID: "s1", Final: true, Source: scanner, Start: at, End: at}}
}

func recordEvent(k event.Kind, at time.Time, scanEntry *event.Entry, es ...event.Entry) *event.Event {
	return &event.Event{Kind: k, Time: at, Source: scanner.String(), Followup: &event.Followup{Scan: scanEntry, Entries: es}}
}

// Review finding 1: entries restored from stored records must not be
// stored again by the next verdict, expiry or clean stop.
func TestRestoreDoesNotStoreRecordsAgain(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0), nil, "")
	w.Add(scanner, FailureEntry(t0.Add(time.Minute), "root", "", 1))
	w.Add(scanner, FailureEntry(t0.Add(2*time.Minute), "root", "", 1))
	v := only(w.Tick(t0.Add(12*time.Minute)), ActVerdict)
	if len(v) != 1 || len(v[0].Records) != 1 {
		t.Fatalf("first verdict: %+v", v)
	}
	store := []*event.Event{reportEvent(t0), recordEvent(event.SSHFailures, t0.Add(12*time.Minute), nil, v[0].Records...),
		{Kind: event.ScanVerdict, Time: t0.Add(12 * time.Minute), Source: scanner.String()}}
	w.Add(scanner, FailureEntry(t0.Add(13*time.Minute), "oracle", "", 1))
	d := w.Drain()
	if len(d) != 1 || len(d[0].Records) != 1 {
		t.Fatalf("drain: %+v", d)
	}
	store = append(store, recordEvent(event.SSHFailures, t0.Add(14*time.Minute), nil, d[0].Records...))
	for restart := range 3 {
		w = NewWatcher(testCfg)
		for _, ev := range store {
			w.Restore(ev)
		}
		if d := w.Drain(); len(d) != 0 {
			t.Fatalf("restart %d stores restored records again: %+v", restart, d)
		}
	}
	u := only(w.Tick(t0.Add(22*time.Minute)), ActVerdict)
	if len(u) != 1 || len(u[0].Report) != 1 || u[0].Report[0].Count != 1 || len(u[0].Records) != 0 || u[0].Severity != event.Medium {
		t.Fatalf("update after restarts: %+v", u)
	}
}

// Review finding 2: the ban is written before the scan event that
// triggered it; restore must still know the address is banned.
func TestRestoreBanBeforeScan(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Restore(&event.Event{Kind: event.Ban, Time: t0, Source: scanner.String(), Summary: "Triggered by: x\nVia: fail2ban (scan_alert)"})
	w.Restore(reportEvent(t0))
	w.Add(scanner, pkt(event.EntryNoReply, 22, t0.Add(10*time.Minute)))
	var blocked, bans bool
	for _, e := range w.watches[scanner].pending.Entries() {
		if e.Kind == event.EntryNoReply && e.Blocked {
			blocked = true
		}
		if e.Kind == event.EntryBan {
			bans = true
		}
	}
	if !blocked || !bans {
		t.Fatalf("blocked=%v ban entry=%v: %+v", blocked, bans, w.watches[scanner].pending.Entries())
	}
}

func TestRestoreIgnoresRecordsFromBeforeTheScan(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Restore(reportEvent(t0))
	w.Restore(recordEvent(event.SSHFailures, t0.Add(time.Minute), nil, FailureEntry(t0.Add(-time.Minute), "root", "", 4)))
	if tl := w.watches[scanner].tally(); tl.Login != 0 || w.watches[scanner].actions != 1 {
		t.Fatalf("pre-scan failures counted: %+v actions=%d", tl, w.watches[scanner].actions)
	}
}

// Review finding 3: a watch lives for window after its latest activity, so
// its scan can be older than what the engine replays.
func TestRestoreWatchOlderThanWindow(t *testing.T) {
	old := scanE("s0", t0.Add(-8*24*time.Hour), t0.Add(-8*24*time.Hour))
	w := NewWatcher(testCfg)
	w.Restore(recordEvent(event.ScanFollowup, t0.Add(-24*time.Hour), &old, pkt(event.EntryNoReply, 22, t0.Add(-25*time.Hour))))
	w.Restore(&event.Event{Kind: event.ScanVerdict, Time: t0.Add(-24 * time.Hour), Source: scanner.String(),
		Followup: &event.Followup{What: WhatLogin, Scan: &old}})
	if !w.Watched(scanner) {
		t.Fatal("watch not restored from its records")
	}
	if acts := only(w.Tick(t0), ActExpire); len(acts) != 0 {
		t.Fatalf("expired although active a day ago")
	}
	w.Add(scanner, pkt(event.EntryConnect, 443, t0.Add(time.Minute)))
	u := only(w.Tick(t0.Add(15*time.Minute)), ActVerdict)
	if len(u) != 1 || u[0].First || u[0].What != WhatLogin || u[0].Scan.ID != "s0" {
		t.Fatalf("update = %+v", u)
	}
}

// Review finding 4: entries dropped as part of a scan continuation must not
// keep counting towards the first verdict.
func TestDroppedContinuationDoesNotCount(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0.Add(time.Hour)), nil, "")
	for i := range 5 {
		w.Add(scanner, pkt(event.EntryConnect, uint16(1000+i), t0.Add(time.Hour+10*time.Second)))
	}
	w.Scan(scanner, scanE("s2", t0.Add(time.Hour+10*time.Second), t0.Add(2*time.Hour)), nil, "")
	if acts := only(w.Tick(t0.Add(5*time.Hour)), ActVerdict); len(acts) != 0 {
		t.Fatalf("verdict for a split scan: %+v", acts)
	}
}
