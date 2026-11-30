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
	"sync/atomic"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/ban"
	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/netgroup"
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

func TestLoginSeverity(t *testing.T) {
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, nil)
	r.start()
	for _, f := range []struct {
		line  string
		prior int
	}{
		{"Accepted publickey for alice from 203.0.113.1 port 5000 ssh2", 0},
		{"Accepted publickey for root from 203.0.113.2 port 5000 ssh2", 0},
		{"Accepted password for alice from 203.0.113.3 port 5000 ssh2", 5},
	} {
		login := failure(t, f.line)
		login.Kind, login.PriorFailures = sshmon.FindLogin, f.prior
		r.e.SSH(login)
	}
	want := map[string]event.Severity{"203.0.113.1": event.Low, "203.0.113.2": event.High, "203.0.113.3": event.Critical}
	n := 0
	for _, ev := range r.stop() {
		if ev.Kind != event.SSHLogin {
			continue
		}
		n++
		if ev.Severity != want[ev.Source] {
			t.Errorf("login from %s: %s, want %s", ev.Source, ev.Severity, want[ev.Source])
		}
	}
	if n != len(want) {
		t.Errorf("%d logins, want %d", n, len(want))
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
		e.banThenPublish(ev, netip.MustParseAddr(ip), &history{}, true, false)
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

// slowBackend holds every ban until release is closed.
type slowBackend struct {
	release chan struct{}
	calls   *atomic.Int32
}

func (b slowBackend) Name() string { return "slow" }
func (b slowBackend) Close()       {}
func (b slowBackend) Ban(ctx context.Context, _ ban.Request) error {
	b.calls.Add(1)
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// A ban backend that does not answer holds up neither detection nor
// notifications: events go out with the ban pending, and the bans are
// recorded once the backend answers.
func TestSlowBansDoNotStallTheEngine(t *testing.T) {
	defer func(w time.Duration) { banWait = w }(banWait)
	banWait = 50 * time.Millisecond
	slow := slowBackend{release: make(chan struct{}), calls: &atomic.Int32{}}
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, func(o *Options) {
		o.NotifyLogins = true
		o.Ban = ban.NewManager(time.Hour, time.Hour, slow)
		o.BanOn = map[event.Kind]bool{event.ScanReport: true}
		o.BanMin = event.Low
	})
	r.start()
	for i := range 20 {
		r.e.Scan(scanFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)})))
	}
	user := netip.MustParseAddr("198.51.100.7")
	en, _ := sshmon.ParseMessage("Accepted publickey for alice from 198.51.100.7 port 5000 ssh2")
	en.Time = time.Now()
	r.e.SSH(sshmon.Finding{Kind: sshmon.FindLogin, Entry: en})
	deadline := time.Now().Add(2 * time.Second)
	for !r.rec.sentAbout(user)[event.SSHLogin] {
		if time.Now().After(deadline) {
			t.Fatalf("login not notified while bans were pending: %v", r.rec.kinds)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for time.Now().Before(deadline) && len(r.rec.sentAbout(netip.AddrFrom4([4]byte{203, 0, 113, 20}))) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if n := slow.calls.Load(); n != 1 {
		t.Errorf("%d bans started, want 1 at a time", n)
	}
	close(slow.release)
	got := r.stop()
	reports := ofKind(got, event.ScanReport)
	if len(reports) != 20 {
		t.Fatalf("%d scan reports stored, want 20", len(reports))
	}
	for _, ev := range reports {
		if acts := strings.Join(ev.Actions, " | "); acts != "ban pending" {
			t.Errorf("%s: actions %q", ev.Source, acts)
		}
	}
	if n := len(ofKind(got, event.Ban)); n != 20 {
		t.Errorf("%d ban events, want 20", n)
	}
}

// Scan is called from the capture loop and must never wait for the engine.
func TestScanNeverBlocks(t *testing.T) {
	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	done := make(chan struct{})
	go func() {
		for range 3000 {
			e.Scan(scanFrom(fuSrc))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Scan blocked with the engine not running")
	}
	if n := e.droppedScans.Load(); n != 3000-int64(cap(e.in)) {
		t.Errorf("%d reports dropped", n)
	}
}

// Raw probes can carry any source address, so with require_handshake only a
// scanner that completed a handshake, or one sshd logged, is banned, and
// never the host's gateway or resolver.
func TestBanRequiresProvenSource(t *testing.T) {
	forged, proven, brute, gateway := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2"),
		netip.MustParseAddr("203.0.113.3"), netip.MustParseAddr("192.0.2.1")
	var bans int
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, func(o *Options) {
		o.Ban = ban.NewManager(time.Hour, time.Hour, countingBackend{&bans})
		o.BanOn = map[event.Kind]bool{event.ScanReport: true, event.SSHBruteforce: true}
		o.BanMin = event.Medium
		o.RequireHandshake = true
		o.Exempt = func(a netip.Addr) string {
			if a == gateway {
				return "gateway of this host"
			}
			return ""
		}
	})
	r.start()
	r.e.Scan(scanFrom(forged))
	shook := scanFrom(proven)
	shook.Handshake = true
	r.e.Scan(shook)
	fail := failure(t, "Failed password for root from "+brute.String()+" port 5001 ssh2")
	fail.Kind, fail.Failures, fail.Since = sshmon.FindBruteforce, 10, time.Now()
	r.e.SSH(fail)
	gw := scanFrom(gateway)
	gw.Handshake = true
	r.e.Scan(gw)
	got := r.stop()
	want := map[string]string{
		forged.String():  "not banned: no TCP handshake, so the source address may be forged",
		proven.String():  "banned via count",
		brute.String():   "banned via count",
		gateway.String(): "not banned: gateway of this host",
	}
	for _, ev := range got {
		if ev.Kind != event.ScanReport && ev.Kind != event.SSHBruteforce {
			continue
		}
		if acts := strings.Join(ev.Actions, " | "); acts != want[ev.Source] {
			t.Errorf("%s %s: actions %q, want %q", ev.Kind, ev.Source, acts, want[ev.Source])
		}
		delete(want, ev.Source)
	}
	if len(want) > 0 || bans != 2 {
		t.Errorf("missing %v, %d bans", want, bans)
	}
}

type recordingBackend struct{ reqs *[]ban.Request }

func (b recordingBackend) Name() string { return "rec" }
func (b recordingBackend) Close()       {}
func (b recordingBackend) Ban(_ context.Context, r ban.Request) error {
	*b.reqs = append(*b.reqs, r)
	return nil
}

// An IPv6 source can use any address of its /64, so the network is banned
// with the address, unless an address that must never be banned is in it,
// and what one address did counts for the others.
func TestIPv6NetworkBans(t *testing.T) {
	var reqs []ban.Request
	kept := netip.MustParsePrefix("2001:db8:9:9::/64")
	r := newRig(t, filepath.Join(t.TempDir(), "events.jsonl"), fuCfg, func(o *Options) {
		o.Ban = ban.NewManager(time.Hour, time.Hour, recordingBackend{&reqs})
		o.BanOn = map[event.Kind]bool{event.SSHBruteforce: true}
		o.BanMin = event.Medium
		o.Group = netgroup.Grouper{Bits: 64}
		o.NetExempt = func(p netip.Prefix) string {
			if p == kept {
				return "allowlisted 2001:db8:9:9::5 is in it"
			}
			return ""
		}
	})
	r.start()
	brute := func(addr string) {
		f := failure(t, "Failed password for root from "+addr+" port 5001 ssh2")
		f.Kind, f.Failures, f.Since = sshmon.FindBruteforce, 10, time.Now()
		r.e.SSH(f)
	}
	r.e.Scan(scanFrom(netip.MustParseAddr("2001:db8:1:2::1")))
	brute("2001:db8:1:2::1")
	brute("2001:db8:1:2::2")
	brute("2001:db8:9:9::1")
	login := failure(t, "Accepted publickey for root from 2001:db8:1:2::77 port 5002 ssh2")
	login.Kind = sshmon.FindLogin
	r.e.SSH(login)
	got := r.stop()
	want := map[string]string{
		"2001:db8:1:2::1": "banned with 2001:db8:1:2::/64 via rec",
		"2001:db8:1:2::2": "banned via rec",
		"2001:db8:9:9::1": "not banning 2001:db8:9:9::/64: allowlisted 2001:db8:9:9::5 is in it | banned via rec",
	}
	for _, ev := range got {
		switch ev.Kind {
		case event.SSHBruteforce:
			if acts := strings.Join(ev.Actions, " | "); acts != want[ev.Source] {
				t.Errorf("%s: actions %q, want %q", ev.Source, acts, want[ev.Source])
			}
		case event.SSHLogin:
			if ev.Severity != event.Critical || !strings.Contains(ev.Summary, "2001:db8:1:2::1, in the same network, scanned the host") {
				t.Errorf("login %s: %s", ev.Severity, ev.Summary)
			}
		}
	}
	if len(reqs) != 3 || reqs[0].Net.String() != "2001:db8:1:2::/64" || reqs[1].Net.IsValid() || reqs[2].Net.IsValid() {
		t.Errorf("requests %+v", reqs)
	}
}
