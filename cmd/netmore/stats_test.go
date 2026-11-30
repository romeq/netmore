package main

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

var (
	st0 = time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	gap = 90 * time.Second
)

func scanEvent(src string, at time.Time) *event.Event {
	a := netip.MustParseAddr(src)
	return &event.Event{ID: "s-" + src, Kind: event.ScanReport, Time: at, Source: src, Severity: event.Medium,
		Details: "Nmap scan report for 10.0.0.5",
		Origin:  &event.Origin{IP: src},
		Scan: &scan.Report{ID: "s-" + src, Final: true, Source: a, Start: at, End: at, PortsProbed: 1000,
			Techniques: []scan.TechniqueSummary{{Name: "TCP SYN scan", Flag: "-sS"}}}}
}

func failuresEvent(src string, at time.Time, user string, n int) *event.Event {
	return &event.Event{Kind: event.SSHFailures, Time: at, Source: src,
		Followup: &event.Followup{Entries: []event.Entry{followup.FailureEntry(at, user, "password", n)}}}
}

func blockedEvent(src string, at time.Time) *event.Event {
	return &event.Event{Kind: event.ScanFollowup, Time: at, Source: src, Followup: &event.Followup{Entries: []event.Entry{
		{Kind: event.EntryNoReply, Proto: "tcp", Port: 22, First: at, Last: at, Count: 40, Blocked: true}}}}
}

func TestShowTimeline(t *testing.T) {
	src := "203.0.113.50"
	evs := []*event.Event{
		scanEvent(src, st0),
		failuresEvent(src, st0.Add(time.Minute), "root", 3),
		{Kind: event.Ban, Time: st0.Add(2 * time.Minute), Source: src, Summary: "Triggered by: SSH brute force\nVia: fail2ban (ssh_bruteforce)"},
		blockedEvent(src, st0.Add(3*time.Minute)),
		{Kind: event.SSHProbe, Time: st0.Add(4 * time.Minute), Source: src, SSH: &sshmon.Finding{Entry: sshmon.Entry{Time: st0.Add(4 * time.Minute), Detail: "SSH-1.5-x"}}},
		scanEvent("192.0.2.1", st0),
	}
	var b bytes.Buffer
	if err := printTimeline(&b, evs, netip.MustParseAddr(src), false, gap); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "Verdict: came back and tried to log in") {
		t.Fatalf("no verdict:\n%s", out)
	}
	last := -1
	for _, want := range []string{"scan      -sS, 1000 ports", "ssh       3 failures: root×3 (password)", "ban       banned via fail2ban (ssh_bruteforce)", "22/tcp    40 attempts, blocked", "ssh       1 SSH probe: SSH-1.5-x", "Nmap scan report"} {
		i := strings.Index(out, want)
		if i < 0 || i < last {
			t.Fatalf("%q missing or out of order:\n%s", want, out)
		}
		last = i
	}
	if strings.Contains(out, "192.0.2.1") {
		t.Errorf("another source's events shown:\n%s", out)
	}
}

func TestShowNeverScanned(t *testing.T) {
	src := "192.0.2.77"
	var b bytes.Buffer
	if err := printTimeline(&b, []*event.Event{failuresEvent(src, st0, "root", 2)}, netip.MustParseAddr(src), false, gap); err != nil {
		t.Fatal(err)
	}
	if out := b.String(); !strings.Contains(out, "Verdict: never scanned") || strings.Contains(out, "Nmap scan report") {
		t.Errorf("output:\n%s", out)
	}
}

func TestScannerCounts(t *testing.T) {
	verdict := &event.Event{Kind: event.ScanVerdict, Time: st0.Add(time.Hour), Source: "192.0.2.3", Origin: &event.Origin{IP: "192.0.2.3", Indexer: "Censys"}}
	evs := []*event.Event{
		scanEvent("192.0.2.1", st0),
		scanEvent("192.0.2.2", st0), blockedEvent("192.0.2.2", st0.Add(time.Minute)),
		scanEvent("192.0.2.3", st0), failuresEvent("192.0.2.3", st0.Add(time.Minute), "root", 1), verdict,
		failuresEvent("192.0.2.4", st0, "root", 9),
	}
	c := scannerCounts(evs, gap)
	if c[followup.WhatLeft] != 1 || c[followup.WhatBlocked] != 1 || c[followup.WhatLogin] != 1 || c["indexer"] != 1 || c[followup.WhatNever] != 0 {
		t.Errorf("counts = %v", c)
	}
}

func TestUsersTriedDoesNotDoubleCount(t *testing.T) {
	brute := func(src string, users map[string]int) *event.Event {
		return &event.Event{Kind: event.SSHBruteforce, Source: src, SSH: &sshmon.Finding{Kind: sshmon.FindBruteforce, Users: users}}
	}
	evs := []*event.Event{
		brute("192.0.2.1", map[string]int{"root": 5}),
		failuresEvent("192.0.2.1", st0, "root", 7),
		brute("192.0.2.2", map[string]int{"admin": 3}),
		brute("192.0.2.2", map[string]int{"admin": 6}),
	}
	u := usersTried(evs)
	if u["root"] != 7 || u["admin"] != 6 {
		t.Errorf("users = %v", u)
	}
}

func show(t *testing.T, src string, evs ...*event.Event) string {
	t.Helper()
	var b bytes.Buffer
	if err := printTimeline(&b, evs, netip.MustParseAddr(src), false, gap); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func bruteEvent(src string, since, at time.Time, n int) *event.Event {
	return &event.Event{Kind: event.SSHBruteforce, Time: at, Source: src, Severity: event.High,
		SSH: &sshmon.Finding{Kind: sshmon.FindBruteforce, Failures: n, Since: since, Users: map[string]int{"root": n}}}
}

// Review finding 5: stores written before ssh_failures existed still show
// brute forcers, counted once per burst.
func TestShowOldStoreBruteforce(t *testing.T) {
	src := "203.0.113.50"
	out := show(t, src, scanEvent(src, st0), bruteEvent(src, st0.Add(time.Minute), st0.Add(90*time.Second), 5), bruteEvent(src, st0.Add(time.Minute), st0.Add(2*time.Minute), 10))
	if !strings.Contains(out, "Verdict: came back and tried to log in") || !strings.Contains(out, "10 failures") || strings.Contains(out, "5 failures") {
		t.Errorf("output:\n%s", out)
	}
	only := show(t, "192.0.2.9", bruteEvent("192.0.2.9", st0, st0.Add(time.Minute), 5))
	if !strings.Contains(only, "Verdict: never scanned") || !strings.Contains(only, "5 failures") {
		t.Errorf("brute force only:\n%s", only)
	}
}

func TestShowSplitScanIsOneScan(t *testing.T) {
	src := "203.0.113.50"
	a := scanEvent(src, st0)
	a.Scan.End = st0.Add(time.Hour)
	b := scanEvent(src, st0.Add(time.Hour+30*time.Second))
	b.ID, b.Scan.ID = "s2", "s2"
	if out := show(t, src, a, b); !strings.Contains(out, "Verdict: scanned and left") || strings.Count(out, "scan      ") != 1 {
		t.Errorf("output:\n%s", out)
	}
}

func TestShowFailuresBeforeScanDontCount(t *testing.T) {
	src := "203.0.113.50"
	out := show(t, src, failuresEvent(src, st0.Add(-time.Hour), "root", 3), scanEvent(src, st0))
	if !strings.Contains(out, "Verdict: scanned and left") || !strings.Contains(out, "3 failures") {
		t.Errorf("output:\n%s", out)
	}
}

func TestTermSafe(t *testing.T) {
	for in, want := range map[string]string{
		"SSH login: deploy from 203.0.113.7\n\tdetails": "SSH login: deploy from 203.0.113.7\n\tdetails",
		"a\x1b]2;owned\x07b":                            "a?]2;owned?b",
		"x\u202eexe.txt\xff":                            "x?exe.txt?",
		"Zürich":                                        "Zürich",
	} {
		if got := termSafe(in); got != want {
			t.Errorf("termSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShowTimelineIsTermSafe(t *testing.T) {
	src := "203.0.113.50"
	ev := scanEvent(src, st0)
	ev.Title = "scan\x1b]2;owned\x07"
	ev.Details = "Nmap scan report\x1b[2J"
	var b bytes.Buffer
	if err := printTimeline(&b, []*event.Event{ev}, netip.MustParseAddr(src), false, gap); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(b.String(), 0x1b) || strings.ContainsRune(b.String(), 0x07) {
		t.Fatalf("control characters printed: %q", b.String())
	}
}
