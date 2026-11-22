package followup

import "github.com/romeq/netmore/internal/event"

// Tally counts a watch's entries by what they say about the scanner.
type Tally struct {
	Scans    int // scan entries
	Login    int // SSH authentication failures and logins
	Answered int // connections and datagrams this host answered
	Blocked  int // connection attempts with no reply after a ban
	NoReply  int // other attempts with no reply
}

func (t *Tally) Add(e event.Entry) {
	switch e.Kind {
	case event.EntryScan:
		t.Scans++
	case event.EntrySSHFailures, event.EntrySSHLogin:
		t.Login += e.Count
	case event.EntryData, event.EntryConnect, event.EntryRefused, event.EntrySSHConn, event.EntryUDP:
		t.Answered += e.Count
	case event.EntryNoReply:
		if e.Blocked {
			t.Blocked += e.Count
		} else {
			t.NoReply += e.Count
		}
	case event.EntryUDPNoReply:
		t.NoReply += e.Count
	}
}

const (
	WhatLogin     = "tried_to_log_in"
	WhatCameBack  = "came_back"
	WhatBlocked   = "came_back_blocked"
	WhatNoReply   = "came_back_no_reply"
	WhatRescanned = "scanned_again"
	WhatLeft      = "scanned_and_left"
	WhatNever     = "never_scanned"
)

var phrases = map[string]string{
	WhatLogin:     "came back and tried to log in",
	WhatCameBack:  "came back",
	WhatBlocked:   "came back, blocked",
	WhatNoReply:   "came back, no reply",
	WhatRescanned: "scanned again",
	WhatLeft:      "scanned and left",
	WhatNever:     "never scanned",
}

// Phrase is the human wording of a What* value.
func Phrase(what string) string { return phrases[what] }

// Verdict says what a scanner did after its scan: the first rule that
// applies, checked from the most to the least serious.
func Verdict(t Tally, indexer string) (what, line string) {
	switch {
	case t.Scans == 0:
		what = WhatNever
	case t.Login > 0:
		what = WhatLogin
	case t.Answered > 0:
		what = WhatCameBack
	case t.Blocked+t.NoReply > 0 && t.NoReply == 0:
		what = WhatBlocked
	case t.NoReply > 0:
		what = WhatNoReply
	case t.Scans >= 2:
		what = WhatRescanned
	default:
		what = WhatLeft
	}
	line = phrases[what]
	if indexer != "" {
		line = "known indexer (" + indexer + "): " + line
	}
	return what, line
}

// NotifySeverity is the severity of a notification reporting entries: the
// highest among them (bans excluded), capped at low for a known indexer that
// never tried to log in.
func NotifySeverity(entries []event.Entry, t Tally, indexer string) event.Severity {
	sev := event.Info
	for _, e := range entries {
		if Countable(e.Kind) {
			sev = max(sev, e.Severity)
		}
	}
	if indexer != "" && t.Login == 0 {
		sev = min(sev, event.Low)
	}
	return sev
}
