package sshmon

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/romeq/netmore/internal/netgroup"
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
	if final = ofKind(final, FindBruteforce); len(final) != 2 || final[1].Failures != 7 {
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
	if got = ofKind(got, FindBruteforce); len(got) != 1 || got[0].Failures != 3 {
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
	e, ok := parseJournal([]byte(`{"MESSAGE":"Accepted publickey for ops from 10.1.2.3 port 5555 ssh2: RSA SHA256:x","__REALTIME_TIMESTAMP":"1763541000000000","_HOSTNAME":"db1","_PID":"42","_UID":"0"}`))
	if !ok || e.User != "ops" || e.Host != "db1" || e.PID != 42 || e.Time.Unix() != 1763541000 {
		t.Fatalf("%+v", e)
	}
}

// `logger -t sshd` sets SYSLOG_IDENTIFIER=sshd, so journalctl's match lets
// any local user's message through; only root's count.
func TestJournalIgnoresForgedSSHDLines(t *testing.T) {
	for _, uid := range []string{`"_UID":"1000",`, `"_UID":["0"],`, ""} {
		line := `{` + uid + `"MESSAGE":"Failed password for root from 203.0.113.50 port 22 ssh2","SYSLOG_IDENTIFIER":"sshd","_COMM":"sshd"}`
		if e, ok := parseJournal([]byte(line)); ok {
			t.Errorf("%s: accepted forged entry %+v", line, e)
		}
	}
	// The session process, running as the user, logs the logout.
	if _, ok := parseJournal([]byte(`{"_UID":"1000","MESSAGE":"Disconnected from user deploy 203.0.113.7 port 51234"}`)); !ok {
		t.Error("logout from the user's session process dropped")
	}
}

// sshd logs the client's user name with spaces intact. A name that ends in
// " from <addr> port <n>" must not move the failure to that address.
func TestUserNameCannotChooseTheAddress(t *testing.T) {
	const fake = "x from 203.0.113.50 port 22"
	for _, msg := range []string{
		"Failed password for invalid user " + fake + " from 198.51.100.7 port 41234 ssh2",
		"Failed publickey for invalid user " + fake + " from 198.51.100.7 port 41234 ssh2: ED25519 SHA256:abc",
		"Invalid user " + fake + " from 198.51.100.7 port 41234",
		"Connection closed by invalid user x 203.0.113.50 port 22 198.51.100.7 port 41234 [preauth]",
		"Connection reset by authenticating user x 203.0.113.50 port 22 198.51.100.7 port 41234 [preauth]",
		"error: maximum authentication attempts exceeded for invalid user " + fake + " from 198.51.100.7 port 41234 ssh2 [preauth]",
		"User a from 203.0.113.50 not allowed because b from 198.51.100.7 not allowed because not listed in AllowUsers",
		"Disconnected from user x 203.0.113.50 port 22 198.51.100.7 port 41234",
	} {
		e, ok := ParseMessage(msg)
		if !ok || e.Addr.String() != "198.51.100.7" {
			t.Errorf("%s\n got ok=%v addr=%s user=%q", msg, ok, e.Addr, e.User)
		}
	}
	tr := NewTracker(Config{Threshold: 3}, func(f Finding) {
		if f.Entry.Remote != "198.51.100.7" {
			t.Errorf("finding for %s: %+v", f.Entry.Remote, f)
		}
	})
	for i := range 5 {
		e, _ := ParseMessage("Failed password for invalid user " + fake + " from 198.51.100.7 port " + strconv.Itoa(40000+i) + " ssh2")
		e.Time = now
		tr.Handle(e)
	}
}

func TestClientTextIsMadeSafe(t *testing.T) {
	e, ok := ParseMessage("Invalid user a\x1b]2;owned\x07b\u202ec\xff from 198.51.100.7 port 1")
	if !ok || e.User != "a?]2;owned?b?c?" {
		t.Fatalf("user %q", e.User)
	}
	for _, n := range []string{"4611686018427387904", "99999999999999999999"} {
		e, _ = ParseMessage("message repeated " + n + " times: [ Failed password for root from 198.51.100.7 port 1 ssh2]")
		if e.Repeat != maxRepeat {
			t.Errorf("repeated %s times: repeat %d", n, e.Repeat)
		}
	}
}

// FuzzUserName checks, for any user name sshd could log, that the parsed
// address is the one sshd appended and that client text comes out printable.
func FuzzUserName(f *testing.F) {
	for _, s := range []string{"root", "x from 203.0.113.50 port 22", "x 203.0.113.50 port 22", "a from 203.0.113.50 not allowed because b", "", " ", "\x1b[31m"} {
		f.Add(s)
	}
	templates := []string{
		"Failed password for invalid user %s from 198.51.100.7 port 41234 ssh2",
		"Failed password for %s from 198.51.100.7 port 41234 ssh2",
		"Invalid user %s from 198.51.100.7 port 41234",
		"Connection closed by invalid user %s 198.51.100.7 port 41234 [preauth]",
		"Disconnected by authenticating user %s 198.51.100.7 port 41234 [preauth]",
		"maximum authentication attempts exceeded for invalid user %s from 198.51.100.7 port 41234 ssh2 [preauth]",
		"User %s from 198.51.100.7 not allowed because not listed in AllowUsers",
		"Disconnected from user %s 198.51.100.7 port 41234",
	}
	f.Fuzz(func(t *testing.T, user string) {
		if strings.ContainsAny(user, "\r\n") {
			return // sshd escapes these
		}
		for _, tpl := range templates {
			msg := strings.Replace(tpl, "%s", user, 1)
			e, ok := ParseMessage(msg)
			if !ok {
				continue // e.g. a user name that trims the line differently
			}
			if e.Addr.String() != "198.51.100.7" {
				t.Fatalf("%q: parsed address %s", msg, e.Addr)
			}
			if strings.ContainsFunc(e.User, unsafeRune) || !utf8.ValidString(e.User) {
				t.Fatalf("%q: unsafe user %q", msg, e.User)
			}
		}
	})
}

func FuzzParseLine(f *testing.F) {
	for _, s := range []string{
		"Nov 19 08:30:01 web1 sshd[1234]: Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:abc",
		"2026-11-19T08:30:02.123456+00:00 web1 sshd-session[99]: Failed password for root from 198.51.100.23 port 40022 ssh2",
		"Nov 19 08:30:01 web1 sshd[1]: message repeated 3 times: [ Failed password for root from 198.51.100.23 port 40022 ssh2]",
		"Bad protocol version identification 'SSH-1.5-Nmap-SSH1-Hostkey' from 192.0.2.9 port 4444",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		e, ok := ParseLine(line, now)
		if !ok {
			return
		}
		for _, s := range []string{e.User, e.Detail, e.Method, e.Key, e.Remote} {
			if strings.ContainsFunc(s, unsafeRune) || !utf8.ValidString(s) {
				t.Fatalf("%q: unsafe field %q", line, s)
			}
		}
		if e.Repeat < 1 || e.Repeat > maxRepeat {
			t.Fatalf("%q: repeat %d", line, e.Repeat)
		}
		tr := NewTracker(Config{Threshold: 2}, func(Finding) {})
		tr.Handle(e)
		tr.Handle(e)
		_, _ = parseJournal([]byte(`{"_UID":"0","MESSAGE":` + strconv.Quote(line) + `}`))
	})
}

func TestFollowFileSkipsOverlongLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	long := "Nov 19 08:30:01 web1 sshd[1]: Invalid user " + strings.Repeat("a", 3*maxLine) + " from 203.0.113.50 port 1\n"
	ok := "Nov 19 08:30:02 web1 sshd[1]: Invalid user bob from 198.51.100.7 port 2\n"
	if err := os.WriteFile(path, []byte(long+ok), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out := make(chan Entry, 4)
	go func() { _ = FollowFile(ctx, path, true, out) }()
	select {
	case e := <-out:
		if e.Addr.String() != "198.51.100.7" {
			t.Fatalf("first entry %+v", e)
		}
	case <-ctx.Done():
		t.Fatal("no entry")
	}
}

func TestLinkLocalAddressesLoseTheirZone(t *testing.T) {
	e, ok := ParseMessage("Failed password for root from fe80::1%eth0 port 22 ssh2")
	if !ok || e.Addr != netip.MustParseAddr("fe80::1") || !netip.MustParsePrefix("fe80::/10").Contains(e.Addr) || e.Remote != "fe80::1%eth0" {
		t.Fatalf("addr %v remote %q", e.Addr, e.Remote)
	}
}

func TestReadLinesSkipsOverlongLines(t *testing.T) {
	in := "a\r\n" + strings.Repeat("x", 200) + "\nb\n" + strings.Repeat("y", 100000) + "\nc"
	var got []string
	if err := ReadLines(strings.NewReader(in), 150, func(l []byte) { got = append(got, string(l)) }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "a,b,c" {
		t.Fatalf("lines %q", got)
	}
}

// One entry too large for a line must not stop the follower: any local user
// can log one as sshd, and journalctl restarts at the end, losing the rest.
func TestFollowJournalSurvivesHugeEntries(t *testing.T) {
	script := filepath.Join(t.TempDir(), "journalctl")
	body := "#!/bin/sh\nhead -c 3000000 /dev/zero | tr '\\0' 'a'\necho\n" +
		`echo '{"_UID":"0","MESSAGE":"Invalid user bob from 198.51.100.7 port 2"}'` + "\nexec sleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out := make(chan Entry, 1)
	done := make(chan error, 1)
	go func() { done <- FollowJournal(ctx, script, out) }()
	select {
	case e := <-out:
		if e.User != "bob" {
			t.Errorf("entry %+v", e)
		}
	case err := <-done:
		t.Fatalf("follower stopped: %v", err)
	case <-ctx.Done():
		t.Fatal("no entry")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("follower: %v", err)
	}
}

func ofKind(fs []Finding, k Kind) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Kind == k {
			out = append(out, f)
		}
	}
	return out
}

func TestEveryFailureIsReported(t *testing.T) {
	var got []Finding
	tr := NewTracker(Config{Threshold: 5, Window: 10 * time.Minute}, func(f Finding) { got = append(got, f) })
	for i, msg := range []string{
		"Failed password for root from 198.51.100.7 port 4001 ssh2",
		"Failed password for root from 198.51.100.7 port 4002 ssh2",
		"Failed password for root from 198.51.100.7 port 4003 ssh2",
		"Connection closed by authenticating user admin 198.51.100.7 port 4000 [preauth]",
	} {
		e, ok := ParseMessage(msg)
		if !ok {
			t.Fatalf("parse %q", msg)
		}
		e.Time = now.Add(time.Duration(i) * time.Second)
		tr.Handle(e)
	}
	fails := ofKind(got, FindFailure)
	if len(fails) != 4 {
		t.Fatalf("failure findings: %+v", got)
	}
	for i, want := range []string{"root", "root", "root", "admin"} {
		if fails[i].Entry.User != want || fails[i].Failures != 1 || fails[i].Entry.Addr.String() != "198.51.100.7" {
			t.Errorf("failure %d = %+v", i, fails[i])
		}
	}
	if b := ofKind(got, FindBruteforce); len(b) != 0 {
		t.Errorf("brute force below threshold: %+v", b)
	}
}

// Forged sshd lines in a syslog file can name any address, user and port;
// the tracker keeps a bounded amount of them and still follows a real
// brute-forcer that stays active.
func TestTrackerIsBounded(t *testing.T) {
	var brute []Finding
	tr := NewTracker(Config{Threshold: 5, Window: 10 * time.Minute}, func(f Finding) {
		if f.Kind == FindBruteforce && f.Entry.Remote == "198.51.100.23" {
			brute = append(brute, f)
		}
	})
	handle := func(line string, at time.Time) {
		e, ok := ParseMessage(line)
		if !ok {
			t.Fatalf("parse %q", line)
		}
		e.Time = at
		tr.Handle(e)
	}
	at := now
	for i := range 3 * maxSources {
		at = at.Add(time.Millisecond)
		handle(fmt.Sprintf("Failed password for root from 10.%d.%d.%d port 22 ssh2", i>>16&255, i>>8&255, i&255), at)
		handle(fmt.Sprintf("Invalid user u from 192.0.2.1 port %d", i), at)
		if i%1000 == 0 {
			handle("Failed password for root from 198.51.100.23 port 4000 ssh2", at)
		}
	}
	if len(tr.src) > maxSources || len(tr.conns) > maxConns {
		t.Errorf("%d sources, %d connections kept", len(tr.src), len(tr.conns))
	}
	if len(brute) == 0 || brute[0].Failures != 5 {
		t.Errorf("active brute-forcer lost in the flood: %+v", brute)
	}

	long := strings.Repeat("ü", 100)
	for i := range 2000 {
		at = at.Add(10 * time.Millisecond)
		handle(fmt.Sprintf("Failed password for invalid user %s%d from 203.0.113.9 port 22 ssh2", long, i), at)
	}
	s := tr.src["203.0.113.9"]
	if len(s.marks) > maxMarks || len(s.users) > maxUsers {
		t.Errorf("%d marks, %d users kept for one source", len(s.marks), len(s.users))
	}
	total := 0
	for _, m := range s.marks {
		total += m.n
	}
	if total != 2000 {
		t.Errorf("%d failures counted, want 2000", total)
	}
	for u := range s.users {
		if len(u) > maxUserLength+len("…") || !utf8.ValidString(u) {
			t.Errorf("user name kept as %q", u)
		}
	}
}

// Failures from the addresses of one IPv6 /64 add up, so rotating through
// them does not stay under the threshold.
func TestRotatingIPv6FailuresAddUp(t *testing.T) {
	var got []Finding
	tr := NewTracker(Config{Threshold: 5, FinalCounts: true, Group: netgroup.Grouper{Bits: 64}}, func(f Finding) { got = append(got, f) })
	for i := range 6 {
		e, _ := ParseMessage(fmt.Sprintf("Failed password for root from 2001:db8:bad:1::%x port 4000 ssh2", i+1))
		e.Time = now.Add(time.Duration(i) * time.Second)
		tr.Handle(e)
		e, _ = ParseMessage(fmt.Sprintf("Failed password for root from 2001:db8:%x::1 port 4000 ssh2", i+1))
		e.Time = now.Add(time.Duration(i) * time.Second)
		tr.Handle(e)
	}
	brute := ofKind(got, FindBruteforce)
	if len(brute) != 1 || brute[0].Failures != 5 || brute[0].Net != "2001:db8:bad:1::/64" || brute[0].Entry.Addr.String() != "2001:db8:bad:1::5" {
		t.Fatalf("bruteforce findings: %+v", brute)
	}
	e, _ := ParseMessage("Accepted password for root from 2001:db8:bad:1::99 port 4001 ssh2")
	e.Time = now.Add(10 * time.Second)
	tr.Handle(e)
	if last := got[len(got)-1]; last.Kind != FindLogin || last.PriorFailures != 6 || last.Net != "2001:db8:bad:1::/64" {
		t.Fatalf("login finding: %+v", last)
	}
	got = nil
	tr.Flush()
	if brute = ofKind(got, FindBruteforce); len(brute) != 1 || brute[0].Failures != 6 || brute[0].Entry.Addr.String() != "2001:db8:bad:1::6" {
		t.Errorf("final counts: %+v", brute)
	}
}
