package followup

import (
	"fmt"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/sshmon"
)

func pastOf(ps []event.Past) string {
	out := ""
	for _, p := range ps {
		out += fmt.Sprintf("%s %d %v; ", p.Kind, p.Count, p.Tools)
	}
	return out
}

func pastScan(id, tool string, at time.Time) event.Entry {
	return event.Entry{Kind: event.EntryScan, ID: id, Tool: tool, First: at, Last: at.Add(time.Second), Count: 1}
}

func probeAt(at time.Time) event.Entry {
	return ProbeEntry(sshmon.Finding{Entry: sshmon.Entry{Time: at, Type: sshmon.BadBanner, Detail: "SSH-1.5-x"}})
}

func TestPastIsChronologicalAndExcludesTheCurrentScan(t *testing.T) {
	w := NewWatcher(Config{ScanGap: 90 * time.Second, Window: time.Hour})
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	w.Scan(scanner, pastScan("s1", "nmap", at(0)), nil, "")
	if got := w.Past(scanner, at(0)); len(got) != 0 {
		t.Errorf("first scan has a past: %v", got)
	}
	w.Add(scanner, event.Entry{Kind: event.EntryData, Proto: "tcp", Port: 80, First: at(5), Last: at(5), Count: 10, Samples: []string{"GET / HTTP/1.1"}})
	w.Add(scanner, event.Entry{Kind: event.EntrySSHFailures, First: at(10), Last: at(10), Count: 1})
	w.Add(scanner, probeAt(at(15)))
	w.Add(scanner, probeAt(at(16)))
	w.Add(scanner, event.Entry{Kind: event.EntryBan, First: at(17), Last: at(17), Count: 1})
	w.Scan(scanner, pastScan("s2", "unknown", at(20)), nil, "")
	w.Scan(scanner, pastScan("s3", "nmap", at(30)), nil, "")
	w.Scan(scanner, pastScan("s3", "nmap", at(30)), nil, "") // its report
	want := "scan 2 [nmap unknown]; http 10 []; ssh_failures 1 []; ssh_probe 2 []; "
	if got := pastOf(w.Past(scanner, at(30))); got != want {
		t.Errorf("past = %q, want %q", got, want)
	}
	// Seen from later activity, the latest scan counts too.
	if got := pastOf(w.Past(scanner, at(40))); got != "scan 3 [nmap unknown]; http 10 []; ssh_failures 1 []; ssh_probe 2 []; " {
		t.Errorf("past after the scan = %q", got)
	}
}

// A verdict clears the entries it reported; they stay in the past.
func TestPastSurvivesVerdicts(t *testing.T) {
	w := NewWatcher(Config{ScanGap: time.Minute, Window: time.Hour, Quiet: time.Minute, Interval: time.Minute, MaxWait: time.Hour})
	w.Scan(scanner, pastScan("s1", "nmap", t0), nil, "")
	w.Add(scanner, event.Entry{Kind: event.EntrySSHFailures, First: t0.Add(time.Minute), Last: t0.Add(time.Minute), Count: 3})
	w.Tick(t0.Add(10 * time.Minute))
	if got := pastOf(w.Past(scanner, t0.Add(time.Hour))); got != "scan 1 [nmap]; ssh_failures 3 []; " {
		t.Errorf("past = %q", got)
	}
}

// What belongs to a scan still running is not its past.
func TestPastLeavesOutTheRunningScan(t *testing.T) {
	w := NewWatcher(Config{ScanGap: time.Minute, Window: time.Hour})
	w.Scan(scanner, pastScan("s1", "nmap", t0), nil, "")
	w.Add(scanner, probeAt(t0.Add(10*time.Minute)))
	second := t0.Add(20 * time.Minute)
	w.Add(scanner, probeAt(second.Add(time.Second)))
	w.Add(scanner, event.Entry{Kind: event.EntryConnect, Proto: "tcp", Port: 22, First: second, Last: second, Count: 4})
	w.Scan(scanner, pastScan("s2", "nmap", second), nil, "")
	if got := pastOf(w.Past(scanner, second)); got != "scan 1 [nmap]; ssh_probe 1 []; " {
		t.Errorf("past = %q", got)
	}
	// What was part of the scan is not past later either.
	if got := pastOf(w.Past(scanner, second.Add(time.Hour))); got != "scan 2 [nmap]; ssh_probe 1 []; " {
		t.Errorf("later past = %q", got)
	}
}

func TestPastIsBounded(t *testing.T) {
	w := NewWatcher(Config{ScanGap: time.Minute, Window: time.Hour})
	w.Scan(scanner, pastScan("s0", "nmap", t0), nil, "")
	for i := 1; i <= 500; i++ {
		w.Add(scanner, probeAt(t0.Add(time.Duration(i)*time.Hour)))
		w.Scan(scanner, pastScan(fmt.Sprint("s", i), fmt.Sprint("tool", i), t0.Add(time.Duration(i)*time.Hour+30*time.Minute)), nil, "")
	}
	if n := len(w.watches[scanner].past); n > maxPast {
		t.Errorf("%d groups kept", n)
	}
	scans, probes := 0, 0
	for _, p := range w.Past(scanner, t0.Add(1000*time.Hour)) {
		switch p.Kind {
		case event.PastScan:
			scans = p.Count
			if len(p.Tools) > maxPastTools {
				t.Errorf("%d tools kept", len(p.Tools))
			}
		case event.PastSSHProbe:
			probes = p.Count
		}
	}
	if scans != 501 || probes != 500 {
		t.Errorf("%d scans, %d probes", scans, probes)
	}
}

// A probe alone must not change a verdict or cause an update.
func TestProbeIsNotActivity(t *testing.T) {
	w := NewWatcher(Config{ScanGap: time.Minute, Window: time.Hour, Quiet: time.Minute, Interval: time.Minute, MaxWait: time.Hour})
	w.Scan(scanner, pastScan("s1", "nmap", t0), nil, "")
	w.Add(scanner, probeAt(t0.Add(time.Minute)))
	if acts := w.Tick(t0.Add(30 * time.Minute)); len(acts) != 0 {
		t.Errorf("actions %+v", acts)
	}
}

func TestPastRestored(t *testing.T) {
	w := NewWatcher(Config{ScanGap: time.Minute, Window: 1000 * time.Hour})
	probe := func(at time.Time) *event.Event {
		return &event.Event{Kind: event.SSHProbe, Time: at, Source: scanner.String(), SSH: &sshmon.Finding{Entry: sshmon.Entry{Time: at}}}
	}
	w.Restore(probe(t0.Add(-time.Minute))) // before its first scan
	e := pastScan("s1", "nmap", t0)
	w.restoreScan(scanner, e, nil, "")
	w.Restore(probe(t0.Add(5 * time.Minute)))
	w.Restore(&event.Event{Kind: event.ScanFollowup, Time: t0, Source: scanner.String(), Followup: &event.Followup{Entries: []event.Entry{
		{Kind: event.EntryNoReply, Proto: "tcp", Port: 22, First: t0.Add(6 * time.Minute), Last: t0.Add(6 * time.Minute), Count: 2, Blocked: true}}}})
	if got := pastOf(w.Past(scanner, t0.Add(time.Hour))); got != "scan 1 [nmap]; ssh_probe 1 []; blocked 2 []; " {
		t.Errorf("past = %q", got)
	}
}
