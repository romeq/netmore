package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/ban"
	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/netgroup"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

type timedBackend struct{ fakeBackend }

func (timedBackend) Timed() bool { return true }

func banRig(t *testing.T, path string, on event.Kind, backends ...ban.Backend) *rig {
	return newRig(t, path, fuCfg, func(o *Options) {
		o.Ban = ban.NewManager(time.Hour, 6*time.Hour, backends...)
		o.BanOn = map[event.Kind]bool{on: true}
		o.BanMin = event.Medium
	})
}

func bruteFrom(t *testing.T, src netip.Addr) sshmon.Finding {
	f := failure(t, "Failed password for root from "+src.String()+" port 5001 ssh2")
	f.Kind, f.Failures, f.Since = sshmon.FindBruteforce, 10, time.Now()
	return f
}

func TestBanOutcomeRecorded(t *testing.T) {
	r := banRig(t, filepath.Join(t.TempDir(), "e"), event.ScanReport,
		timedBackend{fakeBackend{name: "CrowdSec"}}, fakeBackend{name: "fail2ban jail netmore"}, fakeBackend{name: "cmd", err: errors.New("boom")})
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	got := ofKind(r.stop(), event.ScanReport)[0].Ban
	if got == nil || got.State != event.BanDone || got.At.IsZero() || len(got.Backends) != 3 {
		t.Fatalf("outcome %+v", got)
	}
	if b := got.Backends[0]; b.Name != "CrowdSec" || b.Duration != 6*time.Hour || !b.Banned() {
		t.Errorf("CrowdSec %+v", b)
	}
	if b := got.Backends[1]; b.Duration != 0 || !b.Banned() {
		t.Errorf("fail2ban %+v", b)
	}
	if b := got.Backends[2]; b.Banned() || b.Err != "boom" {
		t.Errorf("cmd %+v", b)
	}
	if got.Prior != nil {
		t.Errorf("prior %+v", got.Prior)
	}
}

func TestBanOutcomeNamesWhatEachBackendBanned(t *testing.T) {
	src := netip.MustParseAddr("2001:db8:1:2::5")
	r := newRig(t, filepath.Join(t.TempDir(), "e"), fuCfg, func(o *Options) {
		o.Ban = ban.NewManager(time.Hour, time.Hour, fakeBackend{name: "a"},
			fakeBackend{name: "b", err: fmt.Errorf("%w: ignoreip", ban.ErrAddressOnly)}, fakeBackend{name: "c", err: fmt.Errorf("%w by c", ban.ErrIgnored)})
		o.BanOn = map[event.Kind]bool{event.ScanReport: true}
		o.Group = netgroup.Grouper{Bits: 64}
	})
	r.start()
	r.e.Scan(scanFrom(src))
	got := ofKind(r.stop(), event.ScanReport)[0].Ban
	if got.State != event.BanDone || got.Backends[0].Net != "2001:db8:1:2::/64" {
		t.Errorf("a: %+v", got)
	}
	if b := got.Backends[1]; b.Net != "" || b.Note == "" || !b.Banned() {
		t.Errorf("b: %+v", b)
	}
	if b := got.Backends[2]; b.Exempt == "" || b.Banned() {
		t.Errorf("c: %+v", b)
	}
}

func TestBanOutcomeStates(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want event.BanState
	}{
		"failed": {errors.New("boom"), event.BanFailed},
		"exempt": {fmt.Errorf("%w by jail", ban.ErrIgnored), event.BanSkipped},
	} {
		r := banRig(t, filepath.Join(t.TempDir(), "e"), event.ScanReport, fakeBackend{name: "a", err: tc.err})
		r.start()
		r.e.Scan(scanFrom(fuSrc))
		if got := ofKind(r.stop(), event.ScanReport)[0].Ban; got == nil || got.State != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	e := New(Options{Ban: ban.NewManager(time.Hour, time.Hour, fakeBackend{}), BanOn: map[event.Kind]bool{event.ScanReport: true}})
	ev := ScanEvent(scanFrom(netip.MustParseAddr("224.0.0.1")), "")
	e.banThenPublish(ev, netip.MustParseAddr("224.0.0.1"), &history{}, true, false)
	if ev.Ban == nil || ev.Ban.State != event.BanSkipped || ev.Ban.Reason != "not a host address" {
		t.Errorf("not a host: %+v", ev.Ban)
	}
}

// A scan from an address banned earlier says so, whatever caused the ban.
func TestScanFromBannedAddress(t *testing.T) {
	r := banRig(t, filepath.Join(t.TempDir(), "e"), event.SSHBruteforce, timedBackend{fakeBackend{name: "CrowdSec"}})
	r.start()
	r.e.SSH(bruteFrom(t, fuSrc))
	time.Sleep(100 * time.Millisecond)
	r.e.Scan(scanFrom(fuSrc))
	got := ofKind(r.stop(), event.ScanReport)[0]
	b := got.Ban
	if b == nil || b.State != event.BanActive || b.Prior == nil || b.Prior.During {
		t.Fatalf("outcome %+v", b)
	}
	if !b.Prior.At.Before(got.Scan.Start) || b.Prior.Until.Sub(b.Prior.At) != 6*time.Hour || b.Prior.Backends[0].Name != "CrowdSec" {
		t.Errorf("prior %+v, scan started %v", b.Prior, got.Scan.Start)
	}
}

func TestScanBannedWhileRunning(t *testing.T) {
	r := banRig(t, filepath.Join(t.TempDir(), "e"), event.ScanAlert, fakeBackend{name: "a"})
	r.start()
	start := time.Now()
	alert, final := scanFrom(fuSrc), scanFrom(fuSrc)
	alert.Start, alert.Final = start, false
	final.Start = start
	r.e.Scan(alert)
	time.Sleep(100 * time.Millisecond)
	r.e.Scan(final)
	got := r.stop()
	if b := ofKind(got, event.ScanAlert)[0].Ban; b.State != event.BanDone || b.Prior != nil {
		t.Errorf("alert %+v", b)
	}
	if b := ofKind(got, event.ScanReport)[0].Ban; b == nil || b.State != event.BanActive || b.Prior == nil || !b.Prior.During {
		t.Errorf("report %+v", b)
	}
}

// Another address's ban is not this one's, unless it covered the network.
func TestPriorBanCoversNetworkOnly(t *testing.T) {
	a, b := netip.MustParseAddr("2001:db8:1:2::5"), netip.MustParseAddr("2001:db8:1:2::6")
	for _, whole := range []bool{true, false} {
		r := newRig(t, filepath.Join(t.TempDir(), "e"), fuCfg, func(o *Options) {
			o.Ban = ban.NewManager(time.Hour, time.Hour, fakeBackend{name: "a"})
			o.BanOn = map[event.Kind]bool{event.SSHBruteforce: true}
			o.Group = netgroup.Grouper{Bits: 64}
			if !whole {
				o.NetExempt = func(netip.Prefix) string { return "allowlist entry overlaps it" }
			}
		})
		r.start()
		r.e.SSH(bruteFrom(t, a))
		time.Sleep(100 * time.Millisecond)
		r.e.Scan(scanFrom(b))
		got := r.stop()
		prior := ofKind(got, event.ScanReport)[0].Ban
		if has := prior != nil && prior.Prior != nil; has != whole {
			t.Errorf("whole network banned %v: prior %+v", whole, prior)
		}
		if nr := ofKind(got, event.SSHBruteforce)[0].Ban.NetReason; (nr == "") != whole {
			t.Errorf("whole %v: net reason %q", whole, nr)
		}
	}
}

// A restart must not make a banned scanner look unbanned.
func TestPriorBanRestored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e")
	r := banRig(t, path, event.SSHBruteforce, timedBackend{fakeBackend{name: "CrowdSec"}})
	r.start()
	r.e.SSH(bruteFrom(t, fuSrc))
	r.stop()

	store, err := event.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	// As older versions stored a ban: without the outcome.
	old := netip.MustParseAddr("198.51.100.99")
	_ = store.Append(&event.Event{Kind: event.Ban, Time: time.Now().Add(-time.Minute), Source: old.String(), Summary: "Triggered by: x\nVia: fail2ban jail netmore (scan_report)"})
	store.Close()

	r = banRig(t, path, event.SSHBruteforce)
	if _, err := r.e.Restore(path, time.Time{}); err != nil {
		t.Fatal(err)
	}
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	r.e.Scan(scanFrom(old))
	for _, ev := range ofKind(r.stop(), event.ScanReport) {
		if ev.Ban == nil || ev.Ban.Prior == nil || len(ev.Ban.Prior.Backends) != 1 {
			t.Errorf("%s: %+v", ev.Source, ev.Ban)
			continue
		}
		name, timed := "CrowdSec", true
		if ev.Source == old.String() {
			name, timed = "fail2ban jail netmore", false
		}
		if p := ev.Ban.Prior; p.Backends[0].Name != name || p.Until.IsZero() == timed {
			t.Errorf("%s: prior %+v", ev.Source, p)
		}
	}
}

func TestRestoreWithoutFollowup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e")
	r := banRig(t, path, event.SSHBruteforce, fakeBackend{name: "a"})
	r.start()
	r.e.SSH(bruteFrom(t, fuSrc))
	r.stop()
	e := New(Options{})
	if _, err := e.Restore(path, time.Time{}); err != nil || len(e.hist) != 1 {
		t.Errorf("err %v, %d remembered", err, len(e.hist))
	}
	if _, err := e.Restore(filepath.Join(t.TempDir(), "none"), time.Time{}); err != nil {
		t.Errorf("no store: %v", err)
	}
}

func TestPastAttached(t *testing.T) {
	r := newRig(t, filepath.Join(t.TempDir(), "e"), fuCfg, func(o *Options) { o.NotifyLogins = true })
	r.start()
	first := scanFrom(fuSrc)
	first.Start, first.End = time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)
	r.e.Scan(first)
	probe := failure(t, "Connection closed by "+fuSrc.String()+" port 5000 [preauth]")
	probe.Kind = sshmon.FindProbe
	probe.Entry.Time = time.Now().Add(-10 * time.Minute)
	r.e.SSH(probe)
	second := scanFrom(fuSrc)
	second.ID = "s2"
	r.e.Scan(second)
	login := failure(t, "Accepted password for root from "+fuSrc.String()+" port 5000 ssh2")
	login.Kind = sshmon.FindLogin
	r.e.SSH(login)
	got := r.stop()
	reports := ofKind(got, event.ScanReport)
	if len(reports[0].Past) != 0 {
		t.Errorf("first scan's past %+v", reports[0].Past)
	}
	p := reports[1].Past
	if len(p) != 2 || p[0].Kind != event.PastScan || p[0].Count != 1 || p[1].Kind != event.PastSSHProbe {
		t.Errorf("second scan's past %+v", p)
	}
	in := ofKind(got, event.SSHLogin)[0]
	if len(in.Past) != 2 || in.Past[0].Count != 2 {
		t.Errorf("login's past %+v", in.Past)
	}
	if in.Scanned == nil || in.Scanned.Source != fuSrc.String() {
		t.Errorf("login's scan %+v", in.Scanned)
	}
}

func TestVerdictCarriesBan(t *testing.T) {
	r := banRig(t, filepath.Join(t.TempDir(), "e"), event.ScanReport, fakeBackend{name: "a"})
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	time.Sleep(50 * time.Millisecond)
	r.e.SSH(failure(t, "Failed password for root from "+fuSrc.String()+" port 5001 ssh2"))
	deadline := time.Now().Add(3 * time.Second)
	for !r.rec.has(event.ScanVerdict) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	vs := ofKind(r.stop(), event.ScanVerdict)
	if len(vs) == 0 || vs[0].Ban == nil || vs[0].Ban.State != event.BanActive || vs[0].Ban.Prior == nil {
		t.Fatalf("verdicts %+v", vs)
	}
}

// A slow backend must not be waited for past banWait.
func TestPendingOutcome(t *testing.T) {
	old := banWait
	banWait = 20 * time.Millisecond
	defer func() { banWait = old }()
	release := make(chan struct{})
	r := banRig(t, filepath.Join(t.TempDir(), "e"), event.ScanReport, blockingBackend{release})
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	time.Sleep(1500 * time.Millisecond)
	close(release)
	if b := ofKind(r.stop(), event.ScanReport)[0].Ban; b == nil || b.State != event.BanPending {
		t.Errorf("outcome %+v", b)
	}
}

type blockingBackend struct{ c chan struct{} }

func (blockingBackend) Name() string                             { return "slow" }
func (blockingBackend) Close()                                   {}
func (b blockingBackend) Ban(context.Context, ban.Request) error { <-b.c; return nil }

// Scans of an address already banned are only stored: whoever is banned and
// keeps scanning shows in the verdict.
func TestScanFromBannedAddressIsNotNotified(t *testing.T) {
	r := banRig(t, filepath.Join(t.TempDir(), "e"), event.SSHBruteforce, fakeBackend{name: "a"})
	r.e.opt.ScanProgress = true
	r.start()
	r.e.SSH(bruteFrom(t, fuSrc))
	time.Sleep(100 * time.Millisecond)
	alert := scanFrom(fuSrc)
	alert.Final = false
	r.e.Scan(alert)
	r.e.Scan(scanFrom(fuSrc))
	other := netip.MustParseAddr("198.51.100.77")
	r.e.Scan(scanFrom(other))
	time.Sleep(200 * time.Millisecond)
	got := r.stop()
	sent := r.rec.sentAbout(fuSrc)
	if sent[event.ScanAlert] || sent[event.ScanReport] || !sent[event.SSHBruteforce] {
		t.Errorf("sent %v", sent)
	}
	if !r.rec.sentAbout(other)[event.ScanReport] {
		t.Error("a scanner that is not banned was not notified")
	}
	n := 0
	for _, ev := range got {
		if ev.Source == fuSrc.String() && (ev.Kind == event.ScanAlert || ev.Kind == event.ScanReport) {
			n++
			if len(ev.Actions) != 1 || ev.Actions[0] != "not notified: already banned before this scan" {
				t.Errorf("%s: actions %q", ev.Kind, ev.Actions)
			}
		}
	}
	if n != 2 {
		t.Errorf("%d scan events stored", n)
	}
}

// A scan that got its source banned is still reported, and so is one whose
// source was banned earlier but no longer is.
func TestScanNotifiedUnlessBannedBefore(t *testing.T) {
	r := banRig(t, filepath.Join(t.TempDir(), "e"), event.ScanAlert, fakeBackend{name: "a"})
	r.e.opt.ScanProgress = true
	r.start()
	start := time.Now()
	alert, final := scanFrom(fuSrc), scanFrom(fuSrc)
	alert.Start, alert.Final, final.Start = start, false, start
	r.e.Scan(alert)
	time.Sleep(100 * time.Millisecond)
	r.e.Scan(final)
	time.Sleep(100 * time.Millisecond)
	r.stop()
	if sent := r.rec.sentAbout(fuSrc); !sent[event.ScanAlert] || !sent[event.ScanReport] {
		t.Errorf("banned during the scan: sent %v", sent)
	}

	r = banRig(t, filepath.Join(t.TempDir(), "e"), event.SSHBruteforce)
	r.e.history(fuSrc).remember(time.Now().Add(-2*time.Hour), fuSrc, []event.BanBackend{{Name: "CrowdSec", Duration: time.Hour}})
	r.start()
	r.e.Scan(scanFrom(fuSrc))
	time.Sleep(100 * time.Millisecond)
	r.stop()
	if !r.rec.sentAbout(fuSrc)[event.ScanReport] {
		t.Error("expired ban: not notified")
	}
}

// Probes and a scanner's return are stored, for verdicts and show; brute
// force and logins are notified by their own events.
func TestProbesAndReturnsAreStoredOnly(t *testing.T) {
	r := newRig(t, filepath.Join(t.TempDir(), "e"), fuCfg, func(o *Options) { o.NotifyLogins = true })
	r.start()
	first := scanFrom(fuSrc)
	first.Start, first.End = time.Now().Add(-time.Minute), time.Now().Add(-time.Minute)
	r.e.Scan(first)
	probe := failure(t, "Connection closed by "+fuSrc.String()+" port 5000 [preauth]")
	probe.Kind, probe.Nmap = sshmon.FindProbe, true
	r.e.SSH(probe)
	r.e.SSH(failure(t, "Failed password for root from "+fuSrc.String()+" port 5001 ssh2"))
	r.e.SSH(bruteFrom(t, fuSrc))
	time.Sleep(300 * time.Millisecond)
	got := r.stop()
	if len(ofKind(got, event.SSHProbe)) != 1 || len(ofKind(got, event.ScanReturn)) != 1 {
		t.Fatalf("stored %v", kinds(got))
	}
	sent := r.rec.sentAbout(fuSrc)
	if sent[event.SSHProbe] || sent[event.ScanReturn] || !sent[event.SSHBruteforce] || !sent[event.ScanVerdict] {
		t.Errorf("sent %v", sent)
	}
	probes := 0
	for _, v := range ofKind(got, event.ScanVerdict) {
		for _, e := range v.Followup.Entries {
			if e.Kind == event.EntrySSHProbe {
				probes += e.Count
			}
		}
	}
	if probes != 1 {
		t.Errorf("%d probes in verdicts", probes)
	}
}

// A return is not notified, so a login by a scanner from days ago must be.
func TestLoginOfWatchedScannerIsHigh(t *testing.T) {
	cfg := fuCfg
	cfg.Window, cfg.Quiet = 168*time.Hour, time.Hour
	r := newRig(t, filepath.Join(t.TempDir(), "e"), cfg, func(o *Options) { o.NotifyLogins = true })
	old := scanFrom(fuSrc)
	old.Start, old.End = time.Now().Add(-72*time.Hour), time.Now().Add(-72*time.Hour)
	r.start()
	r.e.Scan(old)
	for _, src := range []string{fuSrc.String(), "192.0.2.88"} {
		f := failure(t, "Accepted password for alice from "+src+" port 5000 ssh2")
		f.Kind = sshmon.FindLogin
		r.e.SSH(f)
	}
	time.Sleep(100 * time.Millisecond)
	for _, ev := range ofKind(r.stop(), event.SSHLogin) {
		want := event.Low
		if ev.Source == fuSrc.String() {
			want = event.High
		}
		if ev.Severity != want {
			t.Errorf("%s: %s, want %s", ev.Source, ev.Severity, want)
		}
	}
}

// Open ports mean the ban does not block, so such a scan is notified.
func TestBannedScanThatSawOpenPortsIsNotified(t *testing.T) {
	for state, want := range map[string]bool{"open": true, "open|filtered": false, "filtered": false, "closed": false} {
		r := banRig(t, filepath.Join(t.TempDir(), "e"), event.SSHBruteforce, fakeBackend{name: "a"})
		r.start()
		r.e.SSH(bruteFrom(t, fuSrc))
		time.Sleep(100 * time.Millisecond)
		s := scanFrom(fuSrc)
		s.Targets = []scan.TargetReport{{States: map[string]int{state: 1}}}
		r.e.Scan(s)
		time.Sleep(100 * time.Millisecond)
		got := ofKind(r.stop(), event.ScanReport)[0]
		if sent := r.rec.sentAbout(fuSrc)[event.ScanReport]; sent != want || (len(got.Actions) == 0) != want {
			t.Errorf("%s: sent %v, actions %q", state, sent, got.Actions)
		}
	}
}
