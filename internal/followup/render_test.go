package followup

import (
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
)

func TestTimelineLines(t *testing.T) {
	at := func(h, m, s int) time.Time { return time.Date(2026, 11, 19, h, m, s, 0, time.UTC) }
	for _, tc := range []struct {
		e    event.Entry
		want string
	}{
		{event.Entry{Kind: event.EntryScan, First: at(10, 2, 11), Text: "-sS -sV, 1000 ports; saw 22/tcp ssh, 80/tcp http"},
			"11-19 10:02:11  scan      -sS -sV, 1000 ports; saw 22/tcp ssh, 80/tcp http"},
		{event.Entry{Kind: event.EntrySSHFailures, First: at(10, 14, 40), Last: at(10, 17, 40), Count: 14,
			Users: map[string]int{"root": 9, "admin": 3, "ubuntu": 2}, Methods: map[string]int{"password": 14}},
			"11-19 10:14:40  ssh       14 failures in 3m: root×9, admin×3, ubuntu×2 (password)"},
		{event.Entry{Kind: event.EntrySSHFailures, First: at(10, 14, 40), Last: at(10, 14, 50), Count: 1, Users: map[string]int{"root": 1}},
			"11-19 10:14:40  ssh       1 failure: root×1"},
		{event.Entry{Kind: event.EntrySSHLogin, First: at(10, 20, 0), Text: "login: root (publickey)"},
			"11-19 10:20:00  ssh       login: root (publickey)"},
		{event.Entry{Kind: event.EntryData, Proto: "tcp", Port: 80, First: at(10, 18, 2), Count: 1, Samples: []string{"GET /wp-login.php HTTP/1.1 (UA: Mozilla/5.0)"}},
			"11-19 10:18:02  80/tcp    GET /wp-login.php HTTP/1.1 (UA: Mozilla/5.0)"},
		{event.Entry{Kind: event.EntryData, Proto: "tcp", Port: 80, First: at(10, 18, 2), Count: 3, Samples: []string{"GET /", "GET /x"}},
			"11-19 10:18:02  80/tcp    3 connections: GET /; GET /x"},
		{event.Entry{Kind: event.EntryConnect, Proto: "tcp", Port: 443, First: at(10, 19, 0), Count: 2},
			"11-19 10:19:00  443/tcp   2 connections, nothing sent"},
		{event.Entry{Kind: event.EntryRefused, Proto: "tcp", Port: 23, First: at(10, 19, 0), Count: 4},
			"11-19 10:19:00  23/tcp    4 attempts, refused"},
		{event.Entry{Kind: event.EntrySSHConn, Proto: "tcp", Port: 22, First: at(10, 19, 0), Count: 3, Samples: []string{"SSH-2.0-libssh_0.9.6"}},
			"11-19 10:19:00  22/tcp    3 SSH connections: SSH-2.0-libssh_0.9.6"},
		{event.Entry{Kind: event.EntryUDP, Proto: "udp", Port: 161, First: at(10, 19, 0), Count: 1, Samples: []string{"0\\x82..."}},
			"11-19 10:19:00  161/udp   1 datagram answered: 0\\x82..."},
		{event.Entry{Kind: event.EntryUDPNoReply, Proto: "udp", Port: 53, First: at(10, 19, 0), Count: 3},
			"11-19 10:19:00  53/udp    3 datagrams, no reply"},
		{event.Entry{Kind: event.EntryNoReply, Proto: "tcp", Port: 22, First: at(11, 30, 0), Count: 40, Blocked: true},
			"11-19 11:30:00  22/tcp    40 attempts, blocked"},
		{event.Entry{Kind: event.EntryNoReply, Proto: "tcp", Port: 22, First: at(11, 30, 0), Count: 1},
			"11-19 11:30:00  22/tcp    1 attempt, no reply"},
		{event.Entry{Kind: event.EntryBan, First: at(10, 18, 3), Text: "banned via fail2ban (ssh_bruteforce)"},
			"11-19 10:18:03  ban       banned via fail2ban (ssh_bruteforce)"},
	} {
		if got := Timeline([]event.Entry{tc.e}, time.UTC); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.e.Kind, got, tc.want)
		}
	}
}

func TestTimelineSortsByTime(t *testing.T) {
	late := event.Entry{Kind: event.EntryBan, First: t0.Add(time.Hour), Text: "banned"}
	early := event.Entry{Kind: event.EntryScan, First: t0, Text: "-sS, 10 ports"}
	got := Timeline([]event.Entry{late, early}, time.UTC)
	if lines := strings.Split(got, "\n"); len(lines) != 2 || !strings.Contains(lines[0], "scan") {
		t.Errorf("timeline order:\n%s", got)
	}
}
