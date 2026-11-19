package sshmon

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 19, 12, 0, 0, 0, time.Local)

func TestParseLine(t *testing.T) {
	cases := []struct {
		line string
		typ  Type
		user string
		addr string
		port int
	}{
		{"Nov 19 08:30:01 web1 sshd[1234]: Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:abc", Accepted, "deploy", "203.0.113.7", 51234},
		{"2026-11-19T08:30:02.123456+00:00 web1 sshd-session[99]: Failed password for root from 198.51.100.23 port 40022 ssh2", Failed, "root", "198.51.100.23", 40022},
		{"Nov  9 08:30:03 web1 sshd[1]: Failed password for invalid user admin from 198.51.100.23 port 40023 ssh2", Failed, "admin", "198.51.100.23", 40023},
		{"Nov 19 08:30:04 web1 sshd[1]: Invalid user  from 198.51.100.23 port 40024", InvalidUser, "", "198.51.100.23", 40024},
		{"Nov 19 08:30:05 web1 sshd[1]: Connection closed by invalid user oracle 198.51.100.23 port 40025 [preauth]", PreauthClose, "oracle", "198.51.100.23", 40025},
		{"Nov 19 08:30:06 web1 sshd[1]: Did not receive identification string from 192.0.2.4 port 6000", NoIdent, "", "192.0.2.4", 6000},
		{"Nov 19 08:30:07 web1 sshd[1]: Protocol major versions differ for 192.0.2.4 port 6001: SSH-2.0-OpenSSH_9.6 vs. SSH-1.5-Nmap-SSH1-Hostkey", BadBanner, "", "192.0.2.4", 6001},
		{"Nov 19 08:30:08 web1 sshd[1]: Unable to negotiate with 192.0.2.4 port 6002: no matching key exchange method found. Their offer: diffie-hellman-group1-sha1 [preauth]", Negotiation, "", "192.0.2.4", 6002},
		{"Nov 19 08:30:09 web1 sshd[1]: Disconnected from user deploy 203.0.113.7 port 51234", Logout, "deploy", "203.0.113.7", 51234},
		{"Nov 19 08:30:10 web1 sshd[1]: Accepted password for alice from 2001:db8::5 port 2222 ssh2", Accepted, "alice", "2001:db8::5", 2222},
		{"Nov 19 08:30:11 target auth.info sshd[45]: Failed password for alice from 192.0.2.8 port 33 ssh2", Failed, "alice", "192.0.2.8", 33},
		{"Invalid user bob from 192.0.2.9 port 34", InvalidUser, "bob", "192.0.2.9", 34},
	}
	for _, c := range cases {
		e, ok := ParseLine(c.line, now)
		if !ok {
			t.Errorf("not parsed: %s", c.line)
			continue
		}
		if e.Type != c.typ || e.User != c.user || e.Addr.String() != c.addr || e.Port != c.port {
			t.Errorf("%s\n got type=%s user=%q addr=%s port=%d", c.line, e.Type, e.User, e.Addr, e.Port)
		}
	}
	if _, ok := ParseLine("Nov 19 08:30:01 web1 CRON[1]: pam_unix(cron:session): session opened", now); ok {
		t.Error("non-sshd line parsed")
	}
	e, ok := ParseLine("Nov 19 08:30:01 web1 sshd[1]: message repeated 3 times: [ Failed password for root from 198.51.100.23 port 40022 ssh2]", now)
	if !ok || e.Repeat != 3 || e.Type != Failed {
		t.Errorf("repeat: %+v", e)
	}
	e, _ = ParseLine("Dec 31 23:59:59 web1 sshd[1]: Invalid user x from 192.0.2.1 port 1", time.Date(2027, 1, 1, 0, 5, 0, 0, time.Local))
	if e.Time.Year() != 2026 {
		t.Errorf("year rollover: %v", e.Time)
	}
}

func TestBruteforceThenLogin(t *testing.T) {
	var got []Finding
	tr := NewTracker(Config{Threshold: 5, Window: 10 * time.Minute}, func(f Finding) { got = append(got, f) })
	at := now
	for i := 0; i < 12; i++ {
		at = at.Add(2 * time.Second)
		line := "Failed password for root from 198.51.100.23 port " + string(rune('0'+i%10)) + "000 ssh2"
		if i%2 == 1 {
			line = "Failed password for invalid user test" + string(rune('a'+i)) + " from 198.51.100.23 port 7000 ssh2"
		}
		e, _ := ParseMessage(line)
		e.Time = at
		tr.Handle(e)
	}
	var brute []Finding
	for _, f := range got {
		if f.Kind == FindBruteforce {
			brute = append(brute, f)
		}
	}
	if len(brute) != 2 || brute[0].Failures != 5 || brute[1].Failures != 10 {
		t.Fatalf("bruteforce findings: %+v", brute)
	}
	var final []Finding
	ft := NewTracker(Config{Threshold: 5, FinalCounts: true}, func(f Finding) { final = append(final, f) })
	for i := 0; i < 7; i++ {
		e, _ := ParseMessage("Failed password for root from 192.0.2.77 port 1 ssh2")
		e.Time = now.Add(time.Duration(i) * time.Second)
		ft.Handle(e)
	}
	ft.Flush()
	if len(final) != 2 || final[1].Failures != 7 {
		t.Errorf("final counts: %+v", final)
	}

	e, _ := ParseMessage("Accepted password for root from 198.51.100.23 port 9999 ssh2")
	e.Time = at.Add(time.Second)
	tr.Handle(e)
	last := got[len(got)-1]
	if last.Kind != FindLogin || last.PriorFailures != 12 {
		t.Fatalf("login finding: %+v", last)
	}
	if top := strings.Join(last.TopUsers(1), ""); !strings.HasPrefix(top, "root") {
		t.Errorf("top users: %v", last.TopUsers(3))
	}
}

func TestKeyOnlyInvalidUsersCount(t *testing.T) {
	var got []Finding
	tr := NewTracker(Config{Threshold: 3}, func(f Finding) { got = append(got, f) })
	for i, u := range []string{"admin", "ubuntu", "pi"} {
		port := 50000 + i
		for _, msg := range []string{
			"Invalid user " + u + " from 192.0.2.50 port " + strconv.Itoa(port),
			"Connection closed by invalid user " + u + " 192.0.2.50 port " + strconv.Itoa(port) + " [preauth]",
		} {
			e, ok := ParseMessage(msg)
			if !ok {
				t.Fatalf("parse %q", msg)
			}
			e.Time = now
			tr.Handle(e)
		}
	}
	if len(got) != 1 || got[0].Kind != FindBruteforce || got[0].Failures != 3 {
		t.Fatalf("findings: %+v", got)
	}
}

func TestNmapProbeFlagged(t *testing.T) {
	var got []Finding
	tr := NewTracker(Config{}, func(f Finding) { got = append(got, f) })
	e, _ := ParseMessage("Bad protocol version identification 'SSH-1.5-Nmap-SSH1-Hostkey' from 192.0.2.9 port 4444")
	tr.Handle(e)
	if len(got) != 1 || !got[0].Nmap || got[0].Kind != FindProbe {
		t.Fatalf("findings: %+v", got)
	}
}

func TestParseJournal(t *testing.T) {
	e, ok := parseJournal([]byte(`{"MESSAGE":"Accepted publickey for ops from 10.1.2.3 port 5555 ssh2: RSA SHA256:x","__REALTIME_TIMESTAMP":"1763541000000000","_HOSTNAME":"db1","_PID":"42"}`))
	if !ok || e.User != "ops" || e.Host != "db1" || e.PID != 42 || e.Time.Unix() != 1763541000 {
		t.Fatalf("%+v", e)
	}
}
