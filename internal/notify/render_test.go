package notify

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

func clock(h, m, s int) time.Time { return time.Date(2026, 11, 19, h, m, s, 0, time.Local) }

func testOrigin() *event.Origin {
	return &event.Origin{IP: "203.0.113.9", ReverseDNS: []string{"scan-12.example.net"}, City: "Amsterdam", Country: "Netherlands",
		ASN: 64500, ASOrg: "Example Hosting", Network: "203.0.113.0/24", Hops: 14, OSGuess: "Linux/BSD/macOS-like stack (initial TTL 64)"}
}

func fullScan() *event.Event {
	return &event.Event{
		ID: "s1", Kind: event.ScanReport, Severity: event.High, Host: "web1", Source: "203.0.113.9", Title: "Scan from 203.0.113.9", Details: "recon",
		Time: clock(7, 1, 10), Origin: testOrigin(),
		Ban: &event.BanOutcome{State: event.BanDone, At: clock(7, 1, 10), Backends: []event.BanBackend{{Name: "CrowdSec", Duration: 24 * time.Hour}}},
		Past: []event.Past{
			{Kind: event.PastScan, Count: 2, Tools: []string{"nmap", "unknown"}},
			{Kind: event.PastSSHProbe, Count: 2}, {Kind: event.PastHTTP, Count: 10}, {Kind: event.PastSSHFailure, Count: 1}},
		Scan: &scan.Report{
			Final: true, Source: netip.MustParseAddr("203.0.113.9"), Start: clock(7, 0, 52), End: clock(7, 1, 10), Tool: "nmap",
			Techniques: []scan.TechniqueSummary{{Name: "TCP SYN scan", Flag: "-sS", Ports: 1000}}, VersionScan: true,
			OSDetection: &scan.OSDetection{Sent: make([]string, 16), Answered: make([]string, 14), Exposed: "Linux 6.12"},
			Command:     "nmap -sS -sV -O 192.0.2.10", PortsProbed: 1000, Probes: 1070,
			Requests: []string{"GET /", "POST /sdk", "GET /HNAP1", "GET /a", "GET /b"},
			Targets: []scan.TargetReport{{Address: netip.MustParseAddr("192.0.2.10"), States: map[string]int{"open": 2, "closed": 998},
				Ports: []scan.PortResult{
					{Port: 22, Proto: "tcp", State: "open", Service: "ssh", Version: "OpenSSH 9.7 (protocol 2.0)"},
					{Port: 80, Proto: "tcp", State: "open", Service: "http", Version: "nginx"}}}},
		},
	}
}

func check(t *testing.T, name string, e *event.Event, title, short, long string) {
	t.Helper()
	s, l := CompactMessageOf(e), MessageOf(e)
	if s.Title != title || l.Title != title {
		t.Errorf("%s: titles %q, %q, want %q", name, s.Title, l.Title, title)
	}
	if s.Body != strings.TrimPrefix(short, "\n") {
		t.Errorf("%s: short\n%s\nwant\n%s", name, s.Body, short)
	}
	if long != "" && l.Body != strings.TrimPrefix(long, "\n") {
		t.Errorf("%s: long\n%s\nwant\n%s", name, l.Body, long)
	}
	if s.Details != "" {
		t.Errorf("%s: short details %q", name, s.Details)
	}
}

func TestScanReportMessage(t *testing.T) {
	check(t, "report", fullScan(), "[HIGH] web1: 203.0.113.9 scanned 1000 ports, 2 open", `
22/tcp · 80/tcp
SYN, versions, OS detection · nmap -sS -sV -O · took 18s
Banned for 24h via CrowdSec
Previously: 2 scans (nmap, unidentified scanner), 2 SSH probes, 10 HTTP connections, 1 failed SSH login`, `
→ Banned for 24h via CrowdSec

Scanner saw and could have fingerprinted
• OS: Linux 6.12
• 22/tcp  OpenSSH 9.7 (protocol 2.0)
• 80/tcp  nginx
• 998 others closed

Scan (nmap, HTTP probes)
• Requested GET /, POST /sdk, GET /HNAP1 (+2 more)
• nmap -sS -sV -O 192.0.2.10
   • 1000 ports in 18s, from 07:00:52
   • OS detection: 14 of 16 probes answered

From 203.0.113.9 (scan-12.example.net)
• Amsterdam, Netherlands
• AS64500 Example Hosting, 203.0.113.0/24
• 14 hops away, Linux/BSD/macOS-like TTL

Previously
• 2 scans (nmap, unidentified scanner)
• 2 SSH probes, 10 HTTP connections, 1 failed SSH login`)
}

// With less known, lines and sections are left out, not left empty.
func TestScanReportMessageWithLittleData(t *testing.T) {
	e := fullScan()
	e.Severity, e.Ban, e.Past, e.Origin = event.Medium, nil, nil, &event.Origin{IP: "203.0.113.9", Hops: 14}
	e.Scan.OSDetection, e.Scan.VersionScan, e.Scan.Requests = nil, false, nil
	e.Scan.Command = "nmap -sF -p 1-200 192.0.2.10"
	e.Scan.Techniques = []scan.TechniqueSummary{{Name: "TCP FIN scan", Flag: "-sF"}}
	e.Scan.PortsProbed = 200
	e.Scan.Targets[0].States = map[string]int{"closed": 198, "open|filtered": 2}
	e.Scan.Targets[0].Ports = []scan.PortResult{{Port: 22, Proto: "tcp", State: "open|filtered", Service: "ssh"}, {Port: 80, Proto: "tcp", State: "open|filtered", Service: "http"}}
	check(t, "little", e, "[MEDIUM] web1: 203.0.113.9 scanned 200 ports, 2 open|filtered", `
22/tcp · 80/tcp (open|filtered)
FIN · nmap -sF -p 1-200 · took 18s
Not banned`, `
→ Not banned

Scanner saw and could have fingerprinted
• 22/tcp  ssh (open|filtered)
• 80/tcp  http (open|filtered)
• 198 others closed

Scan (nmap)
• nmap -sF -p 1-200 192.0.2.10
   • 200 ports in 18s, from 07:00:52

From 203.0.113.9
• 14 hops away`)

	e.Scan.Targets[0].States = map[string]int{"closed": 200}
	e.Scan.Targets[0].Ports = nil
	m := CompactMessageOf(e)
	if m.Title != "[MEDIUM] web1: 203.0.113.9 scanned 200 ports, none open" || strings.HasPrefix(m.Body, "22") {
		t.Errorf("nothing open: %q %q", m.Title, m.Body)
	}
	if b := MessageOf(e).Body; !strings.Contains(b, "• 200 closed") {
		t.Errorf("long %q", b)
	}
}

// Only nmap may be named as the command that ran.
func TestScanReportWithAnotherTool(t *testing.T) {
	e := fullScan()
	e.Scan.Tool = "ZMap"
	if b := CompactMessageOf(e).Body; !strings.Contains(b, "SYN, versions, OS detection · ZMap · took") {
		t.Errorf("short %q", b)
	}
	if b := MessageOf(e).Body; !strings.Contains(b, "• Like nmap -sS -sV -O 192.0.2.10") || !strings.Contains(b, "Scan (ZMap, HTTP probes)") {
		t.Errorf("long %q", b)
	}
	e.Scan.Tool = "OS-socket scanner (nmap -sT, netcat, scripts)"
	if b := CompactMessageOf(e).Body; !strings.Contains(b, " · unidentified scanner · ") {
		t.Errorf("short %q", b)
	}
}

func TestScanListsAreBounded(t *testing.T) {
	e := fullScan()
	var ports []scan.PortResult
	for i := range 40 {
		ports = append(ports, openPort(uint16(i+1), "svc", strings.Repeat("v", 500)))
	}
	e.Scan.Targets[0].Ports, e.Scan.Targets[0].States["open"] = ports, 40
	if b := CompactMessageOf(e).Body; !strings.HasPrefix(b, "1/tcp · 2/tcp · 3/tcp · 4/tcp · 5/tcp (+35 more)\n") {
		t.Errorf("short %q", b)
	}
	b := MessageOf(e).Body
	if !strings.Contains(b, "• +28 more open") {
		t.Errorf("long lists every port: %d bytes", len(b))
	}
	for _, l := range strings.Split(b, "\n") {
		if len(l) > 210 {
			t.Errorf("%d byte line", len(l))
		}
	}
	e.Scan.Command = "nmap -p " + strings.Repeat("1,3,", 30) + "9 192.0.2.10"
	if b := CompactMessageOf(e).Body; strings.Contains(b, "1,3,1") {
		t.Errorf("short carries the port list: %q", b)
	}
}

func TestScanWordingDetails(t *testing.T) {
	e := fullScan()
	e.Origin = &event.Origin{IP: "203.0.113.9", Network: "private network"}
	if b := MessageOf(e).Body; !strings.Contains(b, "• Private network\n") {
		t.Errorf("%q", b)
	}
	var ports []scan.PortResult
	for i := range 8 {
		ports = append(ports, scan.PortResult{Port: uint16(i + 1), Proto: "udp", State: "open|filtered"})
	}
	e.Scan.Targets[0].Ports, e.Scan.Targets[0].States = ports, map[string]int{"open|filtered": 8}
	if b := CompactMessageOf(e).Body; !strings.HasPrefix(b, "1/udp · 2/udp · 3/udp · 4/udp · 5/udp (open|filtered, +3 more)\n") {
		t.Errorf("%q", b)
	}
	// An ACK scan does not learn which ports are open.
	e.Scan.Targets[0].Ports, e.Scan.Targets[0].States = nil, map[string]int{"unfiltered": 100}
	if m := CompactMessageOf(e); !strings.HasSuffix(m.Title, ", 100 unfiltered") {
		t.Errorf("%q", m.Title)
	}
}

func TestScanDeduplicatesAcrossTargets(t *testing.T) {
	e := fullScan()
	e.Scan.Targets = append(e.Scan.Targets, e.Scan.Targets[0])
	m := CompactMessageOf(e)
	if !strings.HasPrefix(m.Body, "22/tcp · 80/tcp\n") || !strings.HasSuffix(m.Title, ", 2 open") {
		t.Errorf("%q\n%q", m.Title, m.Body)
	}
}

// A scan from a banned address must say clearly that the ban came first.
func TestAlreadyBannedScan(t *testing.T) {
	prior := &event.PriorBan{At: clock(6, 18, 0), Until: clock(6, 18, 0).Add(24 * time.Hour), Backends: []event.BanBackend{{Name: "CrowdSec", Duration: 24 * time.Hour}}}
	e := fullScan()
	e.Past = nil
	e.Ban = &event.BanOutcome{State: event.BanActive, Prior: prior}
	m := CompactMessageOf(e)
	if m.Title != "[HIGH] web1: already banned 203.0.113.9 scanned 1000 ports, 2 open" {
		t.Errorf("title %q", m.Title)
	}
	const line = "Already banned before this scan, at 06:18 for 24h via CrowdSec, yet it saw open ports"
	if !strings.HasSuffix(m.Body, "\n"+line) {
		t.Errorf("short %q", m.Body)
	}
	if b := MessageOf(e).Body; !strings.HasPrefix(b, "→ "+line+"\n") {
		t.Errorf("long %q", b)
	}

	e.Ban = &event.BanOutcome{State: event.BanDone, Backends: prior.Backends, Prior: prior}
	if b := CompactMessageOf(e).Body; !strings.HasSuffix(b, line+"; banned again for 24h via CrowdSec") {
		t.Errorf("banned again: %q", b)
	}
	e.Kind = event.ScanAlert
	if m := CompactMessageOf(e); m.Title != "[HIGH] web1: already banned 203.0.113.9 is scanning" {
		t.Errorf("alert title %q", m.Title)
	}
	e.Kind = event.ScanReport

	blocked := fullScan()
	blocked.Past, blocked.Ban = nil, &event.BanOutcome{State: event.BanActive, Prior: prior}
	blocked.Scan.Targets[0].States, blocked.Scan.Targets[0].Ports = map[string]int{"filtered": 1000}, nil
	if b := CompactMessageOf(blocked).Body; !strings.HasSuffix(b, "\nAlready banned before this scan, at 06:18 for 24h via CrowdSec") {
		t.Errorf("blocked: %q", b)
	}

	during := *prior
	during.At, during.During = clock(7, 1, 0), true
	e.Ban = &event.BanOutcome{State: event.BanActive, Prior: &during}
	m = CompactMessageOf(e)
	if strings.Contains(m.Title, "banned") || !strings.HasSuffix(m.Body, "\nBanned during this scan, at 07:01 for 24h via CrowdSec") {
		t.Errorf("during: %q %q", m.Title, m.Body)
	}

	expired := *prior
	expired.Until = clock(7, 0, 0)
	e.Ban = &event.BanOutcome{State: event.BanDone, Backends: prior.Backends, Prior: &expired}
	m = CompactMessageOf(e)
	if strings.Contains(m.Title, "banned") || !strings.HasSuffix(m.Body, "\nBanned for 24h via CrowdSec; an earlier ban ended before this scan, at 07:00") {
		t.Errorf("expired: %q %q", m.Title, m.Body)
	}

	// fail2ban decides how long; after a day the ban is no longer assumed.
	old := &event.PriorBan{At: clock(6, 18, 0).Add(-72 * time.Hour), Backends: []event.BanBackend{{Name: "fail2ban jail netmore"}}}
	e.Ban = &event.BanOutcome{State: event.BanSkipped, Prior: old}
	m = CompactMessageOf(e)
	if strings.Contains(m.Title, "banned") || !strings.HasSuffix(m.Body, "\nNot banned; last banned before this scan, at 11-16 06:18 via fail2ban") {
		t.Errorf("old: %q %q", m.Title, m.Body)
	}
}

func TestOutcomes(t *testing.T) {
	bk := func(n string) event.BanBackend { return event.BanBackend{Name: n} }
	timed := event.BanBackend{Name: "CrowdSec", Duration: 90 * time.Minute}
	net := event.BanBackend{Name: "CrowdSec", Duration: 24 * time.Hour, Net: "2001:db8:1::/64"}
	only := event.BanBackend{Name: "fail2ban jail netmore", Note: "banned the address only: ignoreip 2001:db8:1::9 is in it"}
	failed := event.BanBackend{Name: "ban command /usr/bin/csf", Err: "csf: exit status 1: no"}
	for _, tc := range []struct {
		name        string
		b           event.BanOutcome
		short, long string
	}{
		{"one", event.BanOutcome{State: event.BanDone, Backends: []event.BanBackend{bk("fail2ban jail netmore")}}, "Banned via fail2ban", ""},
		{"two", event.BanOutcome{State: event.BanDone, Backends: []event.BanBackend{timed, bk("fail2ban jail netmore")}}, "Banned for 1h30m via CrowdSec, and via fail2ban", ""},
		{"network by one backend", event.BanOutcome{State: event.BanDone, Backends: []event.BanBackend{net, only}},
			"Banned with 2001:db8:1::/64 for 24h via CrowdSec, and the address only via fail2ban",
			"Banned with 2001:db8:1::/64 for 24h via CrowdSec, and the address only via fail2ban (ignoreip 2001:db8:1::9 is in it)"},
		{"partly failed", event.BanOutcome{State: event.BanDone, Backends: []event.BanBackend{timed, failed}},
			"Banned for 1h30m via CrowdSec; failed via ban command", "Banned for 1h30m via CrowdSec; failed via ban command (csf: exit status 1: no)"},
		{"failed", event.BanOutcome{State: event.BanFailed, Backends: []event.BanBackend{failed}}, "Ban failed via ban command", "Ban failed via ban command (csf: exit status 1: no)"},
		{"exempt", event.BanOutcome{State: event.BanSkipped, Backends: []event.BanBackend{{Name: "fail2ban jail netmore", Exempt: "ignored by fail2ban jail netmore (ignoreip 192.0.2.0/24)"}}},
			"Not banned: ignored by fail2ban jail netmore (ignoreip 192.0.2.0/24)", ""},
		{"reason", event.BanOutcome{State: event.BanSkipped, Reason: "no TCP handshake, so the source address may be forged"}, "Not banned: no TCP handshake, so the source address may be forged", ""},
		{"pending", event.BanOutcome{State: event.BanPending}, "Ban requested, not confirmed yet", ""},
		{"network kept out", event.BanOutcome{State: event.BanDone, Backends: []event.BanBackend{timed}, NetReason: "2001:db8:1::/64: allowlist entry overlaps it"},
			"Banned for 1h30m via CrowdSec; not its network", "Banned for 1h30m via CrowdSec; not its network 2001:db8:1::/64: allowlist entry overlaps it"},
	} {
		e := fullScan()
		e.Ban, e.Past = &tc.b, nil
		if tc.long == "" {
			tc.long = tc.short
		}
		if b := CompactMessageOf(e).Body; !strings.HasSuffix(b, "\n"+tc.short) {
			t.Errorf("%s: short %q, want %q", tc.name, b, tc.short)
		}
		if b := MessageOf(e).Body; !strings.HasPrefix(b, "→ "+tc.long+"\n") {
			t.Errorf("%s: long %q, want %q", tc.name, b, tc.long)
		}
	}
}

func TestScanAlertMessage(t *testing.T) {
	e := fullScan()
	e.Kind, e.Severity, e.Past = event.ScanAlert, event.Medium, nil
	e.Ban = nil
	const short = `
SYN, versions, OS detection · 1000 ports so far
From Amsterdam, Netherlands; AS64500 Example Hosting
Not banned yet`
	check(t, "alert", e, "[MEDIUM] web1: 203.0.113.9 is scanning", short, "")
	// Its report follows, so the long one is no longer, except where the
	// first event's body is all an incident shows.
	if b := messageOf(e, true).Body; b != strings.TrimPrefix(short, "\n") {
		t.Errorf("alert %q", b)
	}
	if b := messageOf(e, false).Body; !strings.Contains(b, "Scan (nmap, HTTP probes)") {
		t.Errorf("incident alert %q", b)
	}
}

func sshEvent(kind event.Kind, sev event.Severity, f sshmon.Finding) *event.Event {
	f.Entry.Addr, f.Entry.Remote = netip.MustParseAddr("203.0.113.9"), "203.0.113.9"
	return &event.Event{Kind: kind, Severity: sev, Host: "web1", Source: "203.0.113.9", Title: "t", Time: clock(14, 3, 22), SSH: &f, Origin: testOrigin()}
}

func TestLoginMessage(t *testing.T) {
	e := sshEvent(event.SSHLogin, event.Medium, sshmon.Finding{Entry: sshmon.Entry{User: "alice", Method: "publickey", Key: "ED25519 SHA256:abc"}})
	check(t, "login", e, "[MEDIUM] web1: alice logged in over SSH", `
publickey, ED25519 SHA256:abc
From 203.0.113.9; Amsterdam, Netherlands; AS64500 Example Hosting`, `
Login at 14:03:22
• publickey, ED25519 SHA256:abc

From 203.0.113.9 (scan-12.example.net)
• Amsterdam, Netherlands
• AS64500 Example Hosting, 203.0.113.0/24
• 14 hops away, Linux/BSD/macOS-like TTL`)

	e = sshEvent(event.SSHLogin, event.Critical, sshmon.Finding{PriorFailures: 12, Entry: sshmon.Entry{User: "root", Method: "password"}})
	e.Origin = nil
	e.Scanned = &event.ScanSeen{At: clock(13, 50, 0), Source: "203.0.113.9"}
	e.Past = []event.Past{{Kind: event.PastScan, Count: 1, Tools: []string{"nmap"}}, {Kind: event.PastSSHFailure, Count: 12}}
	e.Ban = &event.BanOutcome{State: event.BanActive, Prior: &event.PriorBan{At: clock(13, 55, 0), Backends: []event.BanBackend{{Name: "fail2ban jail netmore"}}}}
	check(t, "break-in", e, "[CRITICAL] web1: root logged in over SSH after 12 failures", `
password
From 203.0.113.9
Already banned before this login, at 13:55 via fail2ban, yet it got through
Scanned this host at 13:50
Previously: 1 scan (nmap), 12 failed SSH logins`, "")

	e.Scanned.Source = "203.0.113.77"
	if b := CompactMessageOf(e).Body; !strings.Contains(b, "203.0.113.77, in the same network, scanned this host at 13:50") {
		t.Errorf("%q", b)
	}
	e.Severity, e.Scanned = event.High, nil
	if m := CompactMessageOf(e); strings.Contains(m.Title, "after") {
		t.Errorf("an ordinary login after a typo: %q", m.Title)
	}
}

func TestBruteforceMessage(t *testing.T) {
	e := sshEvent(event.SSHBruteforce, event.High, sshmon.Finding{Failures: 17, Since: clock(10, 14, 5),
		Users: map[string]int{"root": 9, "admin": 4, "test": 2, "oracle": 1, "pi": 1}})
	e.Ban = &event.BanOutcome{State: event.BanSkipped, Reason: "trusted or local address"}
	check(t, "brute", e, "[HIGH] web1: 203.0.113.9 is brute-forcing SSH, 17 failures since 10:14", `
Tried root×9, admin×4, test×2 (+2 more)
From Amsterdam, Netherlands; AS64500 Example Hosting
Not banned: trusted or local address`, `
→ Not banned: trusted or local address

SSH login attempts
• root×9, admin×4, test×2, oracle×1, pi×1
• 17 failures, from 10:14:05 to 14:03:22

From 203.0.113.9 (scan-12.example.net)
• Amsterdam, Netherlands
• AS64500 Example Hosting, 203.0.113.0/24
• 14 hops away, Linux/BSD/macOS-like TTL`)
	e.SSH.Net = "2001:db8:1::/64"
	if m := CompactMessageOf(e); !strings.Contains(m.Title, "web1: 2001:db8:1::/64 is brute-forcing") || !strings.Contains(m.Body, "latest from 203.0.113.9") {
		t.Errorf("%q %q", m.Title, m.Body)
	}
}

func followupEvent(kind event.Kind) *event.Event {
	sc := event.Entry{Kind: event.EntryScan, Tool: "nmap", First: clock(10, 2, 11), Last: clock(10, 2, 30), Count: 1, Text: "-sS -sV, 1000 ports; saw 22/tcp ssh, 80/tcp http"}
	return &event.Event{Kind: kind, Severity: event.High, Host: "web1", Source: "203.0.113.9", Title: "t", Time: clock(11, 40, 0), Origin: testOrigin(),
		Details: "timeline",
		Followup: &event.Followup{First: true, What: "tried_to_log_in", Verdict: "came back and tried to log in", Scan: &sc, Entries: []event.Entry{
			sc,
			{Kind: event.EntrySSHFailures, First: clock(10, 14, 40), Last: clock(10, 17, 40), Count: 14, Users: map[string]int{"root": 9, "admin": 3, "ubuntu": 2}, Methods: map[string]int{"password": 14}},
			{Kind: event.EntryData, Proto: "tcp", Port: 80, First: clock(10, 18, 2), Last: clock(10, 18, 2), Count: 1, Samples: []string{"GET /wp-login.php HTTP/1.1"}},
			{Kind: event.EntryBan, First: clock(10, 18, 30), Last: clock(10, 18, 30), Count: 1, Text: "banned via fail2ban jail netmore (ssh_bruteforce)"},
			{Kind: event.EntryNoReply, Proto: "tcp", Port: 22, First: clock(11, 30, 0), Last: clock(11, 30, 9), Count: 40, Blocked: true},
		}}}
}

func TestVerdictMessage(t *testing.T) {
	e := followupEvent(event.ScanVerdict)
	e.Ban = &event.BanOutcome{State: event.BanActive, Prior: &event.PriorBan{At: clock(10, 18, 30), Backends: []event.BanBackend{{Name: "fail2ban jail netmore"}}}}
	const what = `
• 10:02  Scan (nmap): -sS -sV, 1000 ports; saw 22/tcp ssh, 80/tcp http
• 10:14  14 failures in 3m: root×9, admin×3, ubuntu×2 (password)
• 10:18  80/tcp  GET /wp-login.php HTTP/1.1
• 10:18  Banned via fail2ban
• 11:30  22/tcp  40 attempts, blocked
`
	check(t, "verdict", e, "[HIGH] web1: 203.0.113.9 came back and tried to log in", `
14 failed SSH logins (root, admin, ubuntu) · 1 HTTP connection · 40 blocked attempts
Banned via fail2ban at 10:18
Scanned 10:02: -sS -sV, 1000 ports; saw 22/tcp ssh, 80/tcp http`, `
→ Banned via fail2ban at 10:18, 16 min after its scan

What it did`+what+`
From 203.0.113.9 (scan-12.example.net)
• Amsterdam, Netherlands
• AS64500 Example Hosting, 203.0.113.0/24
• 14 hops away, Linux/BSD/macOS-like TTL`)

	e.Followup.First, e.Severity = false, event.Low
	e.Followup.Entries = e.Followup.Entries[4:]
	check(t, "update", e, "[LOW] web1: 203.0.113.9 is still active, 40 new events", `
40 blocked attempts
Banned via fail2ban at 10:18
Scanned 10:02: -sS -sV, 1000 ports; saw 22/tcp ssh, 80/tcp http`, "")
	if b := MessageOf(e).Body; !strings.Contains(b, "\nNew\n• 11:30  22/tcp  40 attempts, blocked\n") {
		t.Errorf("update %q", b)
	}

	e.Ban = nil
	e.Followup.Indexer = "Shodan"
	e.Followup.First, e.Followup.What = true, "scanned_and_left"
	m := CompactMessageOf(e)
	if m.Title != "[LOW] web1: 203.0.113.9 (Shodan) scanned and left" || !strings.Contains(m.Body, "\nNot banned\n") {
		t.Errorf("%q %q", m.Title, m.Body)
	}
}

// Scans after the first one, and whether the address was banned by then, are
// only told by the verdict.
func TestVerdictShowsScansWhileBanned(t *testing.T) {
	e := followupEvent(event.ScanVerdict)
	again := event.Entry{Kind: event.EntryScan, ID: "s2", Tool: "nmap", First: clock(11, 35, 0), Last: clock(11, 35, 9), Count: 1, Text: "-sS, 100 ports"}
	e.Followup.Entries = append(e.Followup.Entries, again)
	e.Ban = &event.BanOutcome{State: event.BanActive, Prior: &event.PriorBan{At: clock(10, 18, 30), Backends: []event.BanBackend{{Name: "fail2ban jail netmore"}}}}
	if b := CompactMessageOf(e).Body; !strings.Contains(b, " · 1 more scan while banned\n") {
		t.Errorf("short %q", b)
	}
	if b := MessageOf(e).Body; !strings.Contains(b, "• 11:35  Scan (nmap) while banned: -sS, 100 ports\n") || !strings.Contains(b, "• 10:02  Scan (nmap): ") {
		t.Errorf("long %q", b)
	}
	e.Followup.Entries = []event.Entry{again, {Kind: event.EntrySSHProbe, First: clock(11, 36, 0), Last: clock(11, 36, 0), Count: 2, Samples: []string{"SSH-1.5-x"}}}
	e.Followup.First = false
	if b := CompactMessageOf(e).Body; !strings.HasPrefix(b, "1 more scan while banned · 2 SSH probes\n") {
		t.Errorf("update %q", b)
	}
	if b := MessageOf(e).Body; !strings.Contains(b, "• 11:36  2 SSH probes: SSH-1.5-x\n") {
		t.Errorf("update long %q", b)
	}
	e.Ban = nil
	if b := CompactMessageOf(e).Body; !strings.HasPrefix(b, "1 more scan · ") {
		t.Errorf("not banned %q", b)
	}
}

func TestVerdictTimelineIsBounded(t *testing.T) {
	e := followupEvent(event.ScanVerdict)
	for i := range 200 {
		e.Followup.Entries = append(e.Followup.Entries, event.Entry{Kind: event.EntryConnect, Proto: "tcp", Port: uint16(i + 1), First: clock(12, 0, 0), Last: clock(12, 0, 0), Count: 1})
	}
	b := MessageOf(e).Body
	if n := strings.Count(b, "\n"); n > 30 {
		t.Errorf("%d lines", n)
	}
	if !strings.Contains(b, "• +190 earlier") {
		t.Errorf("%q", b)
	}
}

func TestSetupWarningMessage(t *testing.T) {
	e := &event.Event{Kind: event.SetupWarning, Severity: event.Medium, Host: "web1", Title: "t", Summary: "- fail2ban is not running", Details: "[fail2ban.running]\nsystemctl start fail2ban"}
	check(t, "one", e, "[MEDIUM] web1: 1 problem keeps NetMore from working fully", `
• fail2ban is not running`, `
• fail2ban is not running

How to fix
fail2ban.running: systemctl start fail2ban`)
	e.Summary += "\n- log rotates away"
	if m := MessageOf(e); m.Title != "[MEDIUM] web1: 2 problems keep NetMore from working fully" {
		t.Errorf("%q", m.Title)
	}
}

func TestTestMessage(t *testing.T) {
	e := &event.Event{Kind: event.Test, Severity: event.High, Host: "web1", Title: "x", Summary: "Notifications work."}
	check(t, "test", e, "[HIGH] web1: test notification", "\nNotifications work.", "\nNotifications work.")
	e.Scan, e.Source, e.Origin, e.Ban = fullScan().Scan, "203.0.113.9", testOrigin(), fullScan().Ban
	m := MessageOf(e)
	if !strings.HasPrefix(m.Body, "Notifications work.\n\nA scan report looks like this:\n\n203.0.113.9 scanned 1000 ports, 2 open\n") || !strings.Contains(m.Body, "Scan (nmap, HTTP probes)") {
		t.Errorf("%q", m.Body)
	}
}

// Events without the data a layout needs fall back to their stored text.
func TestFallbackMessage(t *testing.T) {
	for _, k := range event.Kinds {
		if k == event.Test || k == event.SetupWarning {
			continue
		}
		e := &event.Event{Kind: k, Severity: event.Medium, Title: "Stored title", Summary: "Stored summary", Actions: []string{"banned via x"}}
		if m := MessageOf(e); m.Title != "[MEDIUM] Stored title" || !strings.Contains(m.Body, "Stored summary") {
			t.Errorf("%s: %q %q", k, m.Title, m.Body)
		}
		if m := CompactMessageOf(e); m.Body != "banned via x" {
			t.Errorf("%s: short %q", k, m.Body)
		}
	}
}

// Titles go into headers, so they stay ASCII and on one line.
func TestTitlesAreOneLine(t *testing.T) {
	e := sshEvent(event.SSHLogin, event.High, sshmon.Finding{Entry: sshmon.Entry{User: "a\nb\r\x1b[31m", Method: "password"}})
	if m := MessageOf(e); strings.ContainsAny(m.Title, "\n\r\x1b") {
		t.Errorf("%q", m.Title)
	}
	b := MessageOf(sshEvent(event.SSHLogin, event.Low, sshmon.Finding{Entry: sshmon.Entry{Method: "password", Key: "x\n→ Banned"}})).Body
	if strings.Contains(b, "\n→ Banned") {
		t.Errorf("remote text starts a line: %q", b)
	}
}

func openPort(port uint16, service, version string) scan.PortResult {
	return scan.PortResult{Port: port, Proto: "tcp", State: "open", Service: service, Version: version}
}

func FuzzRender(f *testing.F) {
	f.Add("root", "SSH-2.0-x", "GET / HTTP/1.1", 3, uint8(0))
	f.Add("", "\x00\n", "\xff", -1, uint8(3))
	f.Fuzz(func(t *testing.T, user, detail, text string, n int, k uint8) {
		kind := event.Kinds[int(k)%len(event.Kinds)]
		e := fullScan()
		e.Kind = kind
		e.Scan.PortsProbed = n
		e.Scan.Requests = []string{text}
		e.Scan.Command = text
		e.Scan.Tool = detail
		e.SSH = &sshmon.Finding{Failures: n, PriorFailures: n, Users: map[string]int{user: n}, Entry: sshmon.Entry{User: user, Method: text, Detail: detail, Key: text}}
		e.Followup = &event.Followup{Entries: []event.Entry{{Kind: event.EntryKind(detail), Text: text, Count: n, Samples: []string{text}, Users: map[string]int{user: n}}}, What: detail}
		e.Origin.ReverseDNS = []string{text}
		for _, m := range []Message{MessageOf(e), CompactMessageOf(e)} {
			if strings.ContainsAny(m.Title, "\n\r") {
				t.Errorf("title %q", m.Title)
			}
		}
	})
}
