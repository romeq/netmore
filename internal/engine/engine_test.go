package engine

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/ban"
	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

func TestLoginAfterScanIsCritical(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	store, err := event.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	e := New(Options{Hostname: "web1", Store: store, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), BruteThreshold: 5})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()

	src := netip.MustParseAddr("198.51.100.23")
	e.Scan(&scan.Report{ID: "s1", Final: true, Source: src, Start: time.Now(), End: time.Now(), Tool: "nmap",
		Techniques: []scan.TechniqueSummary{{Name: "TCP SYN scan", Flag: "-sS", Ports: 1000}}, Output: "Nmap scan report"})
	en, _ := sshmon.ParseMessage("Accepted password for root from 198.51.100.23 port 5000 ssh2")
	en.Time = time.Now()
	e.SSH(sshmon.Finding{Kind: sshmon.FindLogin, Entry: en})
	cancel()
	<-done
	store.Close()

	var got []*event.Event
	if err := event.ReadAll(path, time.Time{}, func(ev *event.Event) { got = append(got, ev) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("events: %d", len(got))
	}
	if got[0].Kind != event.ScanReport || got[0].Severity != event.Medium || got[0].Details != "Nmap scan report" || got[0].Scan.Output != "" {
		t.Errorf("scan event %+v", got[0])
	}
	login := got[1]
	if login.Kind != event.SSHLogin || login.Severity != event.Critical || !strings.Contains(login.Summary, "scanned the host") {
		t.Errorf("login event: severity=%s summary=%q", login.Severity, login.Summary)
	}
}

type fakeBackend struct {
	name string
	err  error
}

func (f fakeBackend) Name() string                           { return f.name }
func (f fakeBackend) Close()                                 {}
func (f fakeBackend) Ban(context.Context, ban.Request) error { return f.err }

func TestBanActions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	store, _ := event.OpenStore(path)
	mgr := ban.NewManager(time.Hour, time.Hour, fakeBackend{name: "a"}, fakeBackend{name: "b"}, fakeBackend{name: "c", err: errors.New("boom")})
	e := New(Options{Hostname: "web1", Store: store, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Ban: mgr,
		BanOn: map[event.Kind]bool{event.ScanReport: true}, BanMin: event.Medium})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	e.Scan(&scan.Report{ID: "s1", Final: true, Source: netip.MustParseAddr("198.51.100.23"), Start: time.Now(), End: time.Now(),
		Techniques: []scan.TechniqueSummary{{Name: "TCP SYN scan", Flag: "-sS", Ports: 1000}}})
	cancel()
	<-done
	store.Close()
	var got []*event.Event
	if err := event.ReadAll(path, time.Time{}, func(ev *event.Event) { got = append(got, ev) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Kind != event.Ban || got[1].Kind != event.ScanReport {
		t.Fatalf("events %+v", got)
	}
	acts := strings.Join(got[1].Actions, " | ")
	if acts != "ban failed (c): boom | banned via a, b" {
		t.Errorf("actions %q", acts)
	}
}

type countingBackend struct{ n *int }

func (c countingBackend) Name() string                           { return "count" }
func (c countingBackend) Close()                                 {}
func (c countingBackend) Ban(context.Context, ban.Request) error { *c.n++; return nil }

// Probes can carry any source address, including ones that are no host.
func TestNoBanForNonHostAddresses(t *testing.T) {
	var bans int
	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Ban: ban.NewManager(time.Hour, time.Hour, countingBackend{&bans}),
		BanOn: map[event.Kind]bool{event.ScanReport: true}, BanMin: event.Medium})
	for _, ip := range []string{"0.0.0.0", "::", "255.255.255.255", "224.0.0.1", "ff02::1"} {
		ev := ScanEvent(&scan.Report{Final: true, Source: netip.MustParseAddr(ip), Techniques: []scan.TechniqueSummary{{Flag: "-sS"}}}, "")
		e.ban(context.Background(), ev, netip.MustParseAddr(ip), &history{})
		if len(ev.Actions) != 1 || !strings.Contains(ev.Actions[0], "not banned") {
			t.Errorf("%s: actions %v", ip, ev.Actions)
		}
	}
	if bans != 0 {
		t.Errorf("%d bans", bans)
	}
}

func TestHistoryIsBounded(t *testing.T) {
	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	old := time.Now().Add(-2 * time.Hour)
	for i := range maxHistory + 5000 {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		e.history(ip)
		if i < 100 {
			e.hist[ip].seen = old
		}
	}
	e.handled = 255
	e.gc()
	if n := len(e.hist); n > maxHistory {
		t.Fatalf("%d sources remembered", n)
	}
	if _, ok := e.hist[netip.AddrFrom4([4]byte{10, 0, 0, 1})]; ok {
		t.Error("a quiet source was kept")
	}
}
