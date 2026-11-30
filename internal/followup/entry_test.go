package followup

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

func TestBatchMerges(t *testing.T) {
	b := NewBatch(5)
	b.Add(event.Entry{Kind: event.EntryData, Proto: "tcp", Port: 80, First: t0, Last: t0, Count: 1, Samples: []string{"GET /"}, Severity: event.Medium})
	b.Add(event.Entry{Kind: event.EntryData, Proto: "tcp", Port: 80, First: t0.Add(time.Minute), Last: t0.Add(time.Minute), Count: 1, Samples: []string{"GET /x", "GET /"}, Severity: event.Medium})
	es := b.Entries()
	if len(es) != 1 || es[0].Count != 2 || !reflect.DeepEqual(es[0].Samples, []string{"GET /", "GET /x"}) || !es[0].Last.Equal(t0.Add(time.Minute)) {
		t.Fatalf("merged data = %+v", es)
	}

	b = NewBatch(5)
	for i := range 5 {
		b.Add(FailureEntry(t0.Add(time.Duration(i)*time.Second), "root", "password", 1))
	}
	es = b.Entries()
	if len(es) != 1 || es[0].Count != 5 || es[0].Severity != event.High || es[0].Users["root"] != 5 || es[0].Methods["password"] != 5 {
		t.Fatalf("failures = %+v", es)
	}

	b = NewBatch(5)
	b.Add(event.Entry{Kind: event.EntryScan, ID: "s1", First: t0, Last: t0, Count: 1, Text: "alert", Severity: event.Medium})
	b.Add(event.Entry{Kind: event.EntryScan, ID: "s1", First: t0, Last: t0.Add(time.Minute), Count: 1, Text: "report", Severity: event.High})
	es = b.Entries()
	if len(es) != 1 || es[0].Text != "report" || es[0].Severity != event.High {
		t.Fatalf("scan alert+report = %+v", es)
	}

	b = NewBatch(5)
	for i := range 12 {
		b.Add(event.Entry{Kind: event.EntryData, Proto: "tcp", Port: 80, First: t0, Last: t0, Count: 1, Samples: []string{string(rune('a' + i))}})
	}
	if es = b.Entries(); len(es[0].Samples) != 10 || es[0].Samples[0] != "a" {
		t.Fatalf("samples = %v", es[0].Samples)
	}

	b = NewBatch(5)
	b.Add(BanEntry(t0, "banned via fail2ban (scan_alert)"))
	b.Add(BanEntry(t0.Add(time.Hour), "banned via fail2ban (ssh_bruteforce)"))
	if b.Len() != 2 {
		t.Fatalf("bans merged: %+v", b.Entries())
	}
}

func TestDropSince(t *testing.T) {
	b := NewBatch(5)
	b.Add(event.Entry{Kind: event.EntryConnect, Proto: "tcp", Port: 443, First: t0, Last: t0, Count: 1})
	b.Add(event.Entry{Kind: event.EntryConnect, Proto: "tcp", Port: 80, First: t0.Add(2 * time.Minute), Last: t0.Add(2 * time.Minute), Count: 1})
	b.Add(FailureEntry(t0.Add(3*time.Minute), "root", "password", 1))
	b.DropSince(t0.Add(time.Minute), func(e event.Entry) bool { return e.Kind == event.EntrySSHFailures })
	es := b.Entries()
	if len(es) != 2 || es[0].Port != 443 || es[1].Kind != event.EntrySSHFailures {
		t.Fatalf("after DropSince: %+v", es)
	}
}

func TestScanEntryText(t *testing.T) {
	r := &scan.Report{ID: "s1", Source: netip.MustParseAddr("203.0.113.50"), Start: t0, End: t0.Add(30 * time.Second), VersionScan: true,
		Techniques:  []scan.TechniqueSummary{{Name: "TCP SYN scan", Flag: "-sS"}},
		PortsProbed: 1000,
		Targets: []scan.TargetReport{{Ports: []scan.PortResult{
			{Port: 22, Proto: "tcp", State: "open", Service: "ssh", Version: "OpenSSH 9.7"},
			{Port: 80, Proto: "tcp", State: "open", Service: "http"},
			{Port: 443, Proto: "tcp", State: "closed", Service: "https"},
		}}}}
	e := ScanEntry(r, event.High)
	if e.Kind != event.EntryScan || e.ID != "s1" || e.Count != 1 || !e.First.Equal(t0) || !e.Last.Equal(r.End) || e.Severity != event.High {
		t.Errorf("entry = %+v", e)
	}
	if want := "-sS -sV, 1000 ports; saw 22/tcp ssh, 80/tcp http"; e.Text != want {
		t.Errorf("text = %q, want %q", e.Text, want)
	}
}

func TestLoginEntrySeverity(t *testing.T) {
	for sev, want := range map[event.Severity]event.Severity{
		event.Low: event.Medium, event.High: event.High, event.Critical: event.Critical,
	} {
		ev := &event.Event{Kind: event.SSHLogin, Severity: sev, SSH: &sshmon.Finding{Kind: sshmon.FindLogin}}
		if got := FromEvent(ev); len(got) != 1 || got[0].Severity != want {
			t.Errorf("%s login: entries %+v, want severity %s", sev, got, want)
		}
	}
}

func TestFromEventRoundTrip(t *testing.T) {
	entries := []event.Entry{
		{Kind: event.EntryConnect, Proto: "tcp", Port: 443, First: t0, Last: t0, Count: 2, Severity: event.Low},
		{Kind: event.EntryNoReply, Proto: "tcp", Port: 22, First: t0, Last: t0.Add(time.Hour), Count: 40, Blocked: true, Severity: event.Low},
	}
	b, err := json.Marshal(&event.Event{Kind: event.ScanFollowup, Time: t0, Followup: &event.Followup{Entries: entries}})
	if err != nil {
		t.Fatal(err)
	}
	var ev event.Event
	if err := json.Unmarshal(b, &ev); err != nil {
		t.Fatal(err)
	}
	if got := FromEvent(&ev); !reflect.DeepEqual(got, entries) {
		t.Errorf("FromEvent = %+v", got)
	}
	ban := &event.Event{Kind: event.Ban, Time: t0, Summary: "Triggered by: SSH brute force from 203.0.113.50\nVia: fail2ban (ssh_bruteforce)"}
	if got := FromEvent(ban); len(got) != 1 || got[0].Kind != event.EntryBan || got[0].Text != "banned via fail2ban (ssh_bruteforce)" {
		t.Errorf("ban entry = %+v", got)
	}
	if got := FromEvent(&event.Event{Kind: event.SSHProbe}); got != nil {
		t.Errorf("probe gave entries: %+v", got)
	}
}
