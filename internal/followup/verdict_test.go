package followup

import (
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
)

func TestVerdictOrder(t *testing.T) {
	for _, tc := range []struct {
		t       Tally
		indexer string
		what    string
		line    string
	}{
		{Tally{Scans: 1}, "", WhatLeft, "scanned and left"},
		{Tally{Scans: 2}, "", WhatRescanned, "scanned again"},
		{Tally{Scans: 1, Blocked: 3}, "", WhatBlocked, "came back, blocked"},
		{Tally{Scans: 1, Blocked: 1, NoReply: 1}, "", WhatNoReply, "came back, no reply"},
		{Tally{Scans: 2, NoReply: 1}, "", WhatNoReply, "came back, no reply"},
		{Tally{Scans: 1, Answered: 1}, "", WhatCameBack, "came back"},
		{Tally{Scans: 1, Login: 2, Answered: 5}, "", WhatLogin, "came back and tried to log in"},
		{Tally{Login: 3}, "", WhatNever, "never scanned"},
		{Tally{Scans: 1, Answered: 1}, "Censys", WhatCameBack, "known indexer (Censys): came back"},
	} {
		what, line := Verdict(tc.t, tc.indexer)
		if what != tc.what || line != tc.line {
			t.Errorf("Verdict(%+v, %q) = %q, %q; want %q, %q", tc.t, tc.indexer, what, line, tc.what, tc.line)
		}
	}
}

func TestNotifySeverity(t *testing.T) {
	data := event.Entry{Kind: event.EntryData, Count: 1, Severity: event.Medium}
	fails := event.Entry{Kind: event.EntrySSHFailures, Count: 2, Severity: event.Medium}
	blocked := event.Entry{Kind: event.EntryNoReply, Count: 4, Blocked: true, Severity: event.Low}
	ban := event.Entry{Kind: event.EntryBan, Severity: event.High}
	sev := func(indexer string, es ...event.Entry) event.Severity {
		var tl Tally
		for _, e := range es {
			tl.Add(e)
		}
		return NotifySeverity(es, tl, indexer)
	}
	if got := sev("Censys", data); got != event.Low {
		t.Errorf("indexer data = %s, want low", got)
	}
	if got := sev("Censys", fails); got != event.Medium {
		t.Errorf("indexer ssh failures = %s, want medium", got)
	}
	if got := sev("", blocked); got != event.Low {
		t.Errorf("blocked only = %s, want low", got)
	}
	if got := sev("", blocked, ban); got != event.Low {
		t.Errorf("ban entry counted in severity: %s", got)
	}
}

func TestTallyCounts(t *testing.T) {
	var tl Tally
	for _, e := range []event.Entry{
		{Kind: event.EntryScan, Count: 1},
		{Kind: event.EntrySSHFailures, Count: 14},
		{Kind: event.EntrySSHLogin, Count: 1},
		{Kind: event.EntryConnect, Count: 2},
		{Kind: event.EntryRefused, Count: 1},
		{Kind: event.EntrySSHConn, Count: 3},
		{Kind: event.EntryUDP, Count: 1},
		{Kind: event.EntryData, Count: 1},
		{Kind: event.EntryNoReply, Count: 5, Blocked: true},
		{Kind: event.EntryNoReply, Count: 2},
		{Kind: event.EntryUDPNoReply, Count: 1},
		{Kind: event.EntryBan, Count: 1},
	} {
		tl.Add(e)
	}
	want := Tally{Scans: 1, Login: 15, Answered: 8, Blocked: 5, NoReply: 3}
	if tl != want {
		t.Errorf("tally = %+v, want %+v", tl, want)
	}
}

var t0 = time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
