package followup

import (
	"net/netip"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
)

var (
	scanner = netip.MustParseAddr("203.0.113.50")
	testCfg = Config{Window: 168 * time.Hour, Quiet: 10 * time.Minute, Interval: 10 * time.Minute, MaxWait: time.Hour,
		ReturnDelay: 5 * time.Second, ScanGap: 90 * time.Second, MaxWatched: 3, BruteThreshold: 5}
)

func scanE(id string, first, last time.Time) event.Entry {
	return event.Entry{Kind: event.EntryScan, ID: id, First: first, Last: last, Count: 1, Text: "-sS, 1000 ports", Severity: event.Medium}
}

func pkt(kind event.EntryKind, port uint16, at time.Time) event.Entry {
	sev := event.Low
	if kind == event.EntryData || kind == event.EntryUDP {
		sev = event.Medium
	}
	return event.Entry{Kind: kind, Proto: "tcp", Port: port, First: at, Last: at, Count: 1, Severity: sev}
}

func only(acts []Action, k ActionKind) []Action {
	var out []Action
	for _, a := range acts {
		if a.Kind == k {
			out = append(out, a)
		}
	}
	return out
}

func TestWatcherFirstVerdictAfterQuiet(t *testing.T) {
	w := NewWatcher(testCfg)
	if !w.Scan(scanner, scanE("s1", t0, t0), nil, "") {
		t.Fatal("watch not started")
	}
	w.Add(scanner, FailureEntry(t0.Add(time.Minute), "root", "password", 1))
	w.Add(scanner, FailureEntry(t0.Add(2*time.Minute), "admin", "password", 1))
	acts := w.Tick(t0.Add(2*time.Minute + 5*time.Second))
	if r := only(acts, ActReturn); len(r) != 1 || r[0].Severity != event.High || r[0].Addr != scanner {
		t.Fatalf("return alert: %+v", acts)
	}
	if acts := w.Tick(t0.Add(11 * time.Minute)); len(acts) != 0 {
		t.Fatalf("before quiet: %+v", acts)
	}
	v := only(w.Tick(t0.Add(12*time.Minute)), ActVerdict)
	if len(v) != 1 {
		t.Fatalf("no first verdict")
	}
	a := v[0]
	if !a.First || len(a.Report) != 2 || a.Report[1].Kind != event.EntrySSHFailures || a.Report[1].Count != 2 ||
		len(a.Records) != 1 || a.What != WhatLogin || a.Line != "came back and tried to log in" {
		t.Errorf("first verdict = %+v", a)
	}
	if acts := w.Tick(t0.Add(40 * time.Minute)); len(acts) != 0 {
		t.Errorf("nothing new, but got %+v", acts)
	}
}

func TestWatcherScanOnlyNeverNotifies(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0), nil, "")
	for _, d := range []time.Duration{time.Minute, 11 * time.Minute, 2 * time.Hour, 167 * time.Hour} {
		if acts := w.Tick(t0.Add(d)); len(acts) != 0 {
			t.Fatalf("at +%s: %+v", d, acts)
		}
	}
	if e := only(w.Tick(t0.Add(168*time.Hour)), ActExpire); len(e) != 1 || w.Watched(scanner) {
		t.Fatalf("watch did not expire")
	}
}

func TestWatcherIntervalFixedCadence(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0), nil, "")
	w.Add(scanner, pkt(event.EntryData, 80, t0.Add(time.Minute)))
	T := t0.Add(11 * time.Minute)
	if v := only(w.Tick(T), ActVerdict); len(v) != 1 || !v[0].First {
		t.Fatalf("first verdict missing")
	}
	w.Add(scanner, pkt(event.EntryData, 80, T.Add(3*time.Minute)))
	if v := only(w.Tick(T.Add(10*time.Minute)), ActVerdict); len(v) != 1 || v[0].First || len(v[0].Report) != 1 {
		t.Fatalf("update at T+10m: %+v", v)
	}
	if acts := w.Tick(T.Add(20 * time.Minute)); len(acts) != 0 {
		t.Fatalf("T+20m with nothing new: %+v", acts)
	}
	w.Add(scanner, pkt(event.EntryConnect, 443, T.Add(25*time.Minute)))
	if acts := w.Tick(T.Add(29 * time.Minute)); len(acts) != 0 {
		t.Fatalf("T+29m is between ticks: %+v", acts)
	}
	if v := only(w.Tick(T.Add(30*time.Minute)), ActVerdict); len(v) != 1 || v[0].Report[0].Port != 443 {
		t.Fatalf("update at T+30m: %+v", v)
	}
}

func TestWatcherMaxWaitAndBlockedUpdatesAreLow(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0), nil, "")
	w.Banned(scanner, t0.Add(time.Minute))
	var verdicts []Action
	var at []time.Time
	for now := t0.Add(time.Minute); now.Before(t0.Add(3 * time.Hour)); now = now.Add(30 * time.Second) {
		w.Add(scanner, pkt(event.EntryNoReply, 22, now))
		for _, a := range only(w.Tick(now), ActVerdict) {
			verdicts = append(verdicts, a)
			at = append(at, now)
		}
	}
	if len(verdicts) < 2 {
		t.Fatalf("verdicts: %d", len(verdicts))
	}
	if want := t0.Add(time.Hour + time.Minute); !at[0].Equal(want) || !verdicts[0].First {
		t.Errorf("first verdict at %s, want %s (max_wait after the second entry)", at[0].Format("15:04:05"), want.Format("15:04:05"))
	}
	if verdicts[0].What != WhatBlocked {
		t.Errorf("verdict = %s", verdicts[0].What)
	}
	for _, v := range verdicts[1:] {
		if v.Severity != event.Low {
			t.Errorf("blocked-only update severity %s", v.Severity)
		}
		for _, e := range v.Report {
			if !e.Blocked {
				t.Errorf("entry not marked blocked: %+v", e)
			}
		}
	}
}

func TestRescanDropsPendingConnections(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0.Add(30*time.Second)), nil, "")
	w.Add(scanner, pkt(event.EntryConnect, 443, t0.Add(20*time.Minute)))
	w.Add(scanner, pkt(event.EntryData, 80, t0.Add(21*time.Minute)))
	w.Add(scanner, FailureEntry(t0.Add(22*time.Minute), "root", "", 1))
	if w.Scan(scanner, scanE("s2", t0.Add(20*time.Minute), t0.Add(25*time.Minute)), nil, "") {
		t.Fatal("re-scan started a second watch")
	}
	es := w.watches[scanner].pending.Entries()
	var tl Tally
	for _, e := range es {
		tl.Add(e)
		if e.Kind == event.EntryConnect || e.Kind == event.EntryData {
			t.Errorf("connection kept after re-scan: %+v", e)
		}
	}
	if tl.Scans != 2 || tl.Login != 1 {
		t.Errorf("tally = %+v", tl)
	}
	if r := only(w.Tick(t0.Add(21*time.Minute+10*time.Second)), ActReturn); len(r) != 0 {
		t.Errorf("return alert for a dropped entry: %+v", r)
	}
	if r := only(w.Tick(t0.Add(23*time.Minute)), ActReturn); len(r) != 1 {
		t.Errorf("return alert for the SSH failure is missing")
	}
}

func TestScanContinuation(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0.Add(time.Hour)), nil, "")
	w.Scan(scanner, scanE("s2", t0.Add(time.Hour+30*time.Second), t0.Add(90*time.Minute)), nil, "")
	es := w.watches[scanner].pending.Entries()
	if len(es) != 1 || !es[0].Last.Equal(t0.Add(90*time.Minute)) {
		t.Fatalf("entries = %+v", es)
	}
	if w.watches[scanner].actions != 1 {
		t.Errorf("continuation counted as a new entry")
	}
}

func TestWatcherEvictsOldest(t *testing.T) {
	w := NewWatcher(testCfg)
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4")}
	for i, a := range addrs {
		at := t0.Add(time.Duration(i) * time.Minute)
		w.Scan(a, scanE("s"+a.String(), at, at), nil, "")
	}
	e := only(w.Tick(t0.Add(4*time.Minute)), ActExpire)
	if len(e) != 1 || e[0].Addr != addrs[0] || w.Watched(addrs[0]) || !w.Watched(addrs[3]) {
		t.Fatalf("evicted %+v", e)
	}
}

func TestRestoreSkipsNotified(t *testing.T) {
	src := scanner.String()
	report := &scan.Report{ID: "s1", Final: true, Source: scanner, Start: t0, End: t0}
	evs := []*event.Event{
		{Kind: event.ScanReport, Time: t0, Source: src, Severity: event.Medium, Scan: report, Origin: &event.Origin{IP: src, Indexer: "Censys"}},
		{Kind: event.SSHFailures, Time: t0.Add(12 * time.Minute), Source: src, Followup: &event.Followup{Entries: []event.Entry{FailureEntry(t0.Add(time.Minute), "root", "", 2)}}},
		{Kind: event.ScanReturn, Time: t0.Add(time.Minute + 5*time.Second), Source: src},
		{Kind: event.ScanVerdict, Time: t0.Add(12 * time.Minute), Source: src},
		{Kind: event.ScanFollowup, Time: t0.Add(16 * time.Minute), Source: src, Followup: &event.Followup{Entries: []event.Entry{pkt(event.EntryConnect, 443, t0.Add(15*time.Minute))}}},
	}
	w := NewWatcher(testCfg)
	for _, ev := range evs {
		w.Restore(ev)
	}
	if name, ok := w.Indexer(scanner); !ok || name != "Censys" {
		t.Errorf("indexer = %q, %v", name, ok)
	}
	acts := w.Tick(t0.Add(22 * time.Minute))
	if r := only(acts, ActReturn); len(r) != 0 {
		t.Errorf("return alert repeated after restore")
	}
	v := only(acts, ActVerdict)
	if len(v) != 1 || v[0].First || len(v[0].Report) != 1 || v[0].Report[0].Kind != event.EntryConnect {
		t.Fatalf("update after restore: %+v", v)
	}
	if v[0].What != WhatLogin {
		t.Errorf("verdict forgot the notified login attempts: %s", v[0].What)
	}
}

func TestDrainStoresPendingRecords(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0), nil, "")
	w.Add(scanner, FailureEntry(t0.Add(time.Minute), "root", "", 1))
	d := w.Drain()
	if len(d) != 1 || d[0].Kind != ActStore || len(d[0].Records) != 1 || d[0].Records[0].Kind != event.EntrySSHFailures {
		t.Fatalf("drain = %+v", d)
	}
}
