package followup

import (
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/sshmon"
)

// Updates are rare; what they will report is stored long before.
func TestRecordsAreStoredBetweenUpdates(t *testing.T) {
	cfg := testCfg
	cfg.Interval, cfg.StoreEvery = 24*time.Hour, 10*time.Minute
	w := NewWatcher(cfg)
	w.Scan(scanner, scanE("s1", t0, t0), nil, "")
	w.Add(scanner, FailureEntry(t0.Add(time.Minute), "root", "", 1))
	var verdicts, stored int
	for now := t0; now.Before(t0.Add(30 * time.Hour)); now = now.Add(time.Minute) {
		if now.Equal(t0.Add(2*time.Hour)) || now.Equal(t0.Add(3*time.Hour)) {
			w.Add(scanner, FailureEntry(now, "oracle", "", 1))
		}
		for _, a := range w.Tick(now) {
			for _, r := range a.Records {
				stored += r.Count
			}
			switch a.Kind {
			case ActVerdict:
				verdicts++
				if verdicts == 2 && (a.First || len(a.Report) != 1 || a.Report[0].Count != 2 || len(a.Records) != 0) {
					t.Errorf("update %+v", a)
				}
				if verdicts == 2 && now.Before(t0.Add(24*time.Hour)) {
					t.Errorf("update after %s", now.Sub(t0))
				}
			case ActStore:
				if now.After(t0.Add(3*time.Hour + 12*time.Minute)) {
					t.Errorf("stored late, at %s", now.Sub(t0))
				}
			}
		}
	}
	if verdicts != 2 || stored != 3 {
		t.Errorf("%d verdicts, %d failures stored", verdicts, stored)
	}
}

// Bans and probes alone are no news.
func TestNoUpdateForBansAndProbes(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0), nil, "")
	w.Add(scanner, FailureEntry(t0.Add(time.Minute), "root", "", 1))
	if v := only(w.Tick(t0.Add(12*time.Minute)), ActVerdict); len(v) != 1 {
		t.Fatal("no first verdict")
	}
	w.Add(scanner, BanEntry(t0.Add(13*time.Minute), "banned via x"))
	w.Add(scanner, probeAt(t0.Add(14*time.Minute)))
	if v := only(w.Tick(t0.Add(time.Hour)), ActVerdict); len(v) != 0 {
		t.Errorf("update %+v", v)
	}
	w.Add(scanner, pkt(event.EntryConnect, 443, t0.Add(2*time.Hour)))
	v := only(w.Tick(t0.Add(3*time.Hour)), ActVerdict)
	if len(v) != 1 || len(v[0].Report) != 3 {
		t.Fatalf("update %+v", v)
	}
}

func TestProbesReachTheVerdict(t *testing.T) {
	w := NewWatcher(testCfg)
	w.Scan(scanner, scanE("s1", t0, t0), nil, "")
	w.Add(scanner, probeAt(t0.Add(time.Minute)))
	w.Add(scanner, probeAt(t0.Add(2*time.Minute)))
	w.Add(scanner, pkt(event.EntryConnect, 22, t0.Add(2*time.Minute)))
	v := only(w.Tick(t0.Add(15*time.Minute)), ActVerdict)
	if len(v) != 1 {
		t.Fatal("no verdict")
	}
	if tl := Timeline(v[0].Report, time.UTC); !strings.Contains(tl, "ssh       2 SSH probes: SSH-1.5-x") {
		t.Errorf("timeline %q", tl)
	}
	for _, r := range v[0].Records {
		if r.Kind == event.EntrySSHProbe {
			t.Error("a probe, which has its own event, stored again")
		}
	}
}

func TestProbeFromEvent(t *testing.T) {
	f := sshmon.Finding{Kind: sshmon.FindProbe, Entry: sshmon.Entry{Time: t0, Type: sshmon.NoIdent}}
	es := FromEvent(&event.Event{Kind: event.SSHProbe, Time: t0, SSH: &f})
	if len(es) != 1 || es[0].Kind != event.EntrySSHProbe || Line(es[0]) != "1 SSH probe: no ident" {
		t.Errorf("%+v", es)
	}
}

// With a day between updates a source must not grow its entries without end.
func TestBatchIsBounded(t *testing.T) {
	b := NewBatch(5)
	total := 0
	for i := range 5000 {
		at := t0.Add(time.Duration(i) * time.Second)
		for _, e := range []event.Entry{
			{Kind: event.EntryNoReply, Proto: "tcp", Port: uint16(i), First: at, Last: at, Count: 1, Blocked: true},
			{Kind: event.EntrySSHLogin, First: at, Last: at, Count: 1, Text: "login"},
			scanE("s"+at.String(), at, at),
		} {
			b.Add(e)
			total++
		}
	}
	if n := b.Len(); n > maxBatch+20 {
		t.Errorf("%d entries", n)
	}
	sum := 0
	others := false
	for _, e := range b.Entries() {
		sum += e.Count
		others = others || e.Kind == event.EntryNoReply && e.Port == 0 && strings.Contains(Timeline([]event.Entry{e}, time.UTC), "other ports")
	}
	if sum != total {
		t.Errorf("%d counted, want %d", sum, total)
	}
	if !others {
		t.Error("no entry for the other ports")
	}
}
