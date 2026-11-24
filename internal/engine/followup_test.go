package engine

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
	"github.com/romeq/netmore/internal/notify"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

type recorder struct {
	mu      sync.Mutex
	kinds   []event.Kind
	sources []string
}

func (r *recorder) Name() string { return "rec" }
func (r *recorder) Send(_ context.Context, m notify.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kinds = append(r.kinds, m.Kind)
	src := ""
	if m.Event != nil {
		src = m.Event.Source
	}
	r.sources = append(r.sources, src)
	return nil
}

func (r *recorder) has(k event.Kind) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range r.kinds {
		if x == k {
			return true
		}
	}
	return false
}

var fuCfg = followup.Config{Window: time.Hour, Quiet: 50 * time.Millisecond, Interval: 100 * time.Millisecond, MaxWait: time.Second,
	ReturnDelay: 10 * time.Millisecond, ScanGap: 90 * time.Second, MaxWatched: 100, BruteThreshold: 5}

type rig struct {
	t       *testing.T
	path    string
	store   *event.Store
	rec     *recorder
	e       *Engine
	cancel  func()
	done    chan struct{}
	stopD   func()
	dDone   chan struct{}
	watched []netip.Addr
}

func newRig(t *testing.T, path string, cfg followup.Config, opt func(*Options)) *rig {
	store, err := event.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, path: path, store: store, rec: &recorder{}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	disp := notify.NewDispatcher([]notify.Route{{Notifier: r.rec, MinSeverity: event.Info}}, 0, log)
	o := Options{Hostname: "web1", Store: store, Log: log, Dispatcher: disp, BruteThreshold: 5,
		Followup: followup.NewWatcher(cfg), Failures: followup.NewFailures(50 * time.Millisecond), TickEvery: 10 * time.Millisecond,
		Watch: func(a netip.Addr, on bool) {
			if on {
				r.watched = append(r.watched, a)
			}
		}}
	if opt != nil {
		opt(&o)
	}
	r.e = New(o)
	return r
}

func (r *rig) start() {
	dctx, stopD := context.WithCancel(context.Background())
	r.stopD, r.dDone = stopD, make(chan struct{})
	go func() { r.e.opt.Dispatcher.Run(dctx); close(r.dDone) }()
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel, r.done = cancel, make(chan struct{})
	go func() { r.e.Run(ctx); close(r.done) }()
}

func (r *rig) stop() []*event.Event {
	r.cancel()
	<-r.done
	r.stopD()
	<-r.dDone
	r.store.Close()
	var got []*event.Event
	if err := event.ReadAll(r.path, time.Time{}, func(ev *event.Event) { got = append(got, ev) }); err != nil {
		r.t.Fatal(err)
	}
	return got
}

var fuSrc = netip.MustParseAddr("198.51.100.23")

func scanFrom(src netip.Addr) *scan.Report {
	now := time.Now()
	return &scan.Report{ID: "s-" + src.String(), Final: true, Source: src, Start: now, End: now, Tool: "nmap",
		Techniques: []scan.TechniqueSummary{{Name: "TCP SYN scan", Flag: "-sS", Ports: 1000}}, PortsProbed: 1000, Output: "Nmap scan report"}
}

func failure(t *testing.T, line string) sshmon.Finding {
	en, ok := sshmon.ParseMessage(line)
	if !ok {
		t.Fatalf("parse %q", line)
	}
	en.Time = time.Now()
	return sshmon.Finding{Kind: sshmon.FindFailure, Entry: en, Failures: 1}
}

func kinds(evs []*event.Event) []event.Kind {
	var out []event.Kind
	for _, ev := range evs {
		out = append(out, ev.Kind)
	}
	return out
}

func ofKind(evs []*event.Event, k event.Kind) []*event.Event {
	var out []*event.Event
	for _, ev := range evs {
		if ev.Kind == k {
			out = append(out, ev)
		}
	}
	return out
}

func TestScannerReturnAndVerdict(t *testing.T) {
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, nil)
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	r.e.SSH(failure(t, "Failed password for root from 198.51.100.23 port 5000 ssh2"))
	r.e.SSH(failure(t, "Failed password for admin from 198.51.100.23 port 5001 ssh2"))
	time.Sleep(250 * time.Millisecond)
	got := r.stop()
	want := []event.Kind{event.ScanReport, event.ScanReturn, event.SSHFailures, event.ScanVerdict}
	if ks := kinds(got); len(ks) != len(want) || ks[0] != want[0] || ks[1] != want[1] || ks[2] != want[2] || ks[3] != want[3] {
		t.Fatalf("events = %v, want %v", ks, want)
	}
	if ret := got[1]; ret.Severity != event.High || !strings.HasPrefix(ret.Title, "Scanner came back: 198.51.100.23 tried SSH") {
		t.Errorf("return = %s %q", ret.Severity, ret.Title)
	}
	v := got[3]
	if v.Followup == nil || !v.Followup.First || v.Followup.What != followup.WhatLogin || !strings.Contains(v.Details, "2 failures") ||
		!strings.HasPrefix(v.Title, "Verdict for 198.51.100.23: came back and tried to log in") {
		t.Errorf("verdict = %q %+v\n%s", v.Title, v.Followup, v.Details)
	}
	if !r.rec.has(event.ScanReturn) || !r.rec.has(event.ScanVerdict) || r.rec.has(event.SSHFailures) {
		t.Errorf("notified kinds = %v", r.rec.kinds)
	}
	if len(r.watched) != 1 || r.watched[0] != fuSrc {
		t.Errorf("tracker told to watch %v", r.watched)
	}
}

func TestUnwatchedFailuresRollUp(t *testing.T) {
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, nil)
	r.start()
	r.e.SSH(failure(t, "Failed password for root from 192.0.2.77 port 5000 ssh2"))
	r.e.SSH(failure(t, "Failed password for root from 192.0.2.77 port 5001 ssh2"))
	time.Sleep(200 * time.Millisecond)
	got := r.stop()
	if len(got) != 1 || got[0].Kind != event.SSHFailures || got[0].Source != "192.0.2.77" ||
		got[0].Followup == nil || len(got[0].Followup.Entries) != 1 || got[0].Followup.Entries[0].Count != 2 {
		t.Fatalf("events = %+v", got)
	}
	if len(r.rec.kinds) != 0 {
		t.Errorf("roll-up was notified: %v", r.rec.kinds)
	}
}

func TestTrustedScannerNotWatched(t *testing.T) {
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, func(o *Options) {
		o.Trusted = func(netip.Addr) bool { return true }
	})
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	r.e.SSH(failure(t, "Failed password for root from 198.51.100.23 port 5000 ssh2"))
	time.Sleep(200 * time.Millisecond)
	got := r.stop()
	if len(r.watched) != 0 || len(ofKind(got, event.ScanVerdict)) != 0 || len(ofKind(got, event.ScanReturn)) != 0 {
		t.Fatalf("trusted scanner watched: watch=%v events=%v", r.watched, kinds(got))
	}
}

func TestRestartDoesNotRepeatVerdict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	slow := fuCfg
	slow.Interval = time.Hour
	r := newRig(t, path, slow, nil)
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	r.e.SSH(failure(t, "Failed password for root from 198.51.100.23 port 5000 ssh2"))
	r.e.SSH(failure(t, "Failed password for root from 198.51.100.23 port 5001 ssh2"))
	time.Sleep(200 * time.Millisecond)
	r.e.SSH(failure(t, "Failed password for oracle from 198.51.100.23 port 5002 ssh2"))
	first := r.stop()
	if len(ofKind(first, event.ScanVerdict)) != 1 {
		t.Fatalf("run 1 events: %v", kinds(first))
	}

	r2 := newRig(t, path, fuCfg, nil)
	addrs, err := r2.e.Restore(path, time.Now().Add(-time.Hour))
	if err != nil || len(addrs) != 1 || addrs[0] != fuSrc {
		t.Fatalf("restore = %v, %v", addrs, err)
	}
	r2.start()
	time.Sleep(250 * time.Millisecond)
	all := r2.stop()
	if n := len(ofKind(all, event.ScanReturn)); n != 1 {
		t.Errorf("scan_return events: %d", n)
	}
	verdicts := ofKind(all, event.ScanVerdict)
	if len(verdicts) != 2 {
		t.Fatalf("verdicts: %d (%v)", len(verdicts), kinds(all))
	}
	up := verdicts[1].Followup
	if up.First || len(up.Entries) != 1 || up.Entries[0].Users["oracle"] != 1 || up.Entries[0].Count != 1 {
		t.Errorf("update after restart = %+v", up)
	}
}

func TestMappedSSHAddressMatchesWatch(t *testing.T) {
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, nil)
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	r.e.SSH(failure(t, "Failed password for root from ::ffff:198.51.100.23 port 5000 ssh2"))
	time.Sleep(200 * time.Millisecond)
	got := r.stop()
	v := ofKind(got, event.ScanVerdict)
	if len(v) != 1 || v[0].Followup.What != followup.WhatLogin {
		t.Fatalf("events = %v", kinds(got))
	}
	for _, ev := range ofKind(got, event.SSHFailures) {
		if ev.Source != "198.51.100.23" {
			t.Errorf("roll-up under %s", ev.Source)
		}
	}
}

func TestFollowupObservationsReachVerdict(t *testing.T) {
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, nil)
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	now := time.Now()
	r.e.Followup([]scan.Observation{{Source: fuSrc, Kind: scan.ObsData, Proto: "tcp", Port: 80, First: now, Last: now, Count: 1, Samples: []string{"GET /wp-login.php HTTP/1.1"}}})
	time.Sleep(200 * time.Millisecond)
	got := r.stop()
	fu := ofKind(got, event.ScanFollowup)
	v := ofKind(got, event.ScanVerdict)
	if len(fu) != 1 || len(v) != 1 || v[0].Followup.What != followup.WhatCameBack || !strings.Contains(v[0].Details, "GET /wp-login.php") {
		t.Fatalf("events = %v", kinds(got))
	}
}

// Review findings 1 and 3: two restarts store every failure once, and a
// restart that no longer replays the scan event still rebuilds the watch.
func TestRestartsStoreOnceAndKeepOldWatches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	slow := fuCfg
	slow.Interval = time.Hour
	r := newRig(t, path, slow, nil)
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	afterScan := time.Now() // later than the scan event, earlier than its records
	r.e.SSH(failure(t, "Failed password for root from 198.51.100.23 port 5000 ssh2"))
	r.e.SSH(failure(t, "Failed password for root from 198.51.100.23 port 5001 ssh2"))
	time.Sleep(200 * time.Millisecond)
	r.e.SSH(failure(t, "Failed password for oracle from 198.51.100.23 port 5002 ssh2"))
	r.stop()
	for range 2 {
		r := newRig(t, path, slow, nil)
		if _, err := r.e.Restore(path, time.Time{}); err != nil {
			t.Fatal(err)
		}
		r.start()
		time.Sleep(30 * time.Millisecond)
		r.stop()
	}
	all := []*event.Event{}
	if err := event.ReadAll(path, time.Time{}, func(ev *event.Event) { all = append(all, ev) }); err != nil {
		t.Fatal(err)
	}
	oracle := 0
	for _, ev := range ofKind(all, event.SSHFailures) {
		for _, e := range ev.Followup.Entries {
			oracle += e.Users["oracle"]
		}
		if ev.Followup.Scan == nil || ev.Followup.Scan.Kind != event.EntryScan {
			t.Errorf("watched ssh_failures record without its scan: %+v", ev.Followup)
		}
	}
	if oracle != 1 {
		t.Errorf("oracle failure stored %d times", oracle)
	}
	r3 := newRig(t, path, fuCfg, nil)
	addrs, err := r3.e.Restore(path, afterScan)
	if err != nil || len(addrs) != 1 || addrs[0] != fuSrc {
		t.Fatalf("restore without the scan event = %v, %v", addrs, err)
	}
}
