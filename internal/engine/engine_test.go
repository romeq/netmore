package engine

import (
	"context"
	"errors"
	"fmt"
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

// exemptBackend behaves like a fail2ban jail whose ignoreip covers prefix.
type exemptBackend struct{ prefix netip.Prefix }

func (b exemptBackend) Name() string { return "jail" }
func (b exemptBackend) Close()       {}
func (b exemptBackend) Ban(_ context.Context, r ban.Request) error {
	if b.prefix.Contains(r.IP) {
		return fmt.Errorf("%w by jail (ignoreip %s)", ban.ErrIgnored, b.prefix)
	}
	return nil
}

// sendExemptAndOther feeds a scan, a login and a brute force from each source.
func sendExemptAndOther(t *testing.T, r *rig, srcs ...netip.Addr) {
	for _, src := range srcs {
		r.e.Scan(scanFrom(src))
		en, _ := sshmon.ParseMessage("Accepted publickey for alice from " + src.String() + " port 5000 ssh2")
		en.Time = time.Now()
		r.e.SSH(sshmon.Finding{Kind: sshmon.FindLogin, Entry: en})
		fail := failure(t, "Failed password for root from "+src.String()+" port 5001 ssh2")
		fail.Kind, fail.Failures, fail.Since = sshmon.FindBruteforce, 10, time.Now()
		r.e.SSH(fail)
	}
	time.Sleep(300 * time.Millisecond)
}

func (r *recorder) sentAbout(src netip.Addr) map[event.Kind]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[event.Kind]bool{}
	for i, s := range r.sources {
		if s == src.String() {
			out[r.kinds[i]] = true
		}
	}
	return out
}

// A ban backend's exemptions stop its bans only. Stock CrowdSec whitelists and
// common ignoreip settings cover whole private ranges, so silencing them would
// hide a LAN host that brute-forces its way in. The other backends still ban.
func TestBackendExemptionsStopBansOnly(t *testing.T) {
	exempt := netip.MustParseAddr("192.0.2.10")
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, func(o *Options) {
		o.NotifyLogins = true
		o.Ban = ban.NewManager(time.Hour, time.Hour, exemptBackend{netip.MustParsePrefix("192.0.2.0/24")}, fakeBackend{name: "cmd"})
		o.BanOn = map[event.Kind]bool{event.ScanReport: true, event.SSHBruteforce: true}
		o.BanMin = event.Medium
	})
	r.start()
	sendExemptAndOther(t, r, exempt)
	got := r.stop()

	sent := r.rec.sentAbout(exempt)
	for _, k := range []event.Kind{event.ScanReport, event.SSHLogin, event.SSHBruteforce} {
		if !sent[k] {
			t.Errorf("%s from %s not notified: %v", k, exempt, r.rec.kinds)
		}
	}
	reports := ofKind(got, event.ScanReport)
	if len(reports) != 1 {
		t.Fatalf("scan reports %v", kinds(got))
	}
	acts := strings.Join(reports[0].Actions, " | ")
	if acts != "not banned: ignored by jail (ignoreip 192.0.2.0/24) | banned via cmd" {
		t.Errorf("actions %q", acts)
	}
	for _, ev := range got {
		if strings.Contains(strings.Join(ev.Actions, " "), "not notified") {
			t.Errorf("%s: %q", ev.Kind, ev.Actions)
		}
	}
}

// The allowlist silences a source's routine events but never its logins: a
// trusted network can still hold a compromised host.
func TestAllowlistSilencesAllButLogins(t *testing.T) {
	trusted := netip.MustParseAddr("192.0.2.10")
	other := netip.MustParseAddr("203.0.113.9")
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, func(o *Options) {
		o.NotifyLogins = true
		o.Trusted = func(a netip.Addr) bool { return a == trusted }
	})
	r.start()
	sendExemptAndOther(t, r, trusted, other)
	got := r.stop()

	if sent := r.rec.sentAbout(trusted); !sent[event.SSHLogin] || sent[event.SSHBruteforce] || sent[event.ScanReport] {
		t.Errorf("notified about %s: %v, want the login only", trusted, sent)
	}
	if sent := r.rec.sentAbout(other); !sent[event.ScanReport] || !sent[event.SSHLogin] || !sent[event.SSHBruteforce] {
		t.Errorf("notified about %s: %v, want scan, login and brute force", other, sent)
	}
	var brute bool
	for _, ev := range got {
		if ev.Source != trusted.String() {
			continue
		}
		acts := strings.Join(ev.Actions, " | ")
		switch ev.Kind {
		case event.SSHBruteforce:
			brute = true
			if !strings.Contains(acts, "not notified: in allowlist") {
				t.Errorf("brute force actions %q", acts)
			}
		case event.SSHLogin:
			if strings.Contains(acts, "not notified") {
				t.Errorf("login actions %q", acts)
			}
		}
	}
	if !brute {
		t.Errorf("brute force from %s not stored: %v", trusted, kinds(got))
	}

	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Trusted: func(netip.Addr) bool { return true }})
	if e.silenced(&event.Event{Kind: event.ScanFollowup, Severity: event.Critical, Source: trusted.String()}) {
		t.Error("a critical event from the allowlist was silenced")
	}
}
