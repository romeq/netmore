package notify

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

func openPort(port uint16, service, version string) scan.PortResult {
	return scan.PortResult{Port: port, Proto: "tcp", State: "open", Service: service, Version: version}
}

func scanEvent(ports string, results ...scan.PortResult) *event.Event {
	return &event.Event{
		Kind: event.ScanReport, Severity: event.High, Title: "Scan from 198.51.100.23",
		Scan: &scan.Report{
			Source: netip.MustParseAddr("198.51.100.23"), Ports: ports,
			Targets: []scan.TargetReport{{Ports: results}},
		},
	}
}

func TestCompactDeduplicatesAcrossTargets(t *testing.T) {
	e := scanEvent("22")
	e.Scan.Targets = []scan.TargetReport{{Ports: []scan.PortResult{openPort(22, "ssh", "")}}, {Ports: []scan.PortResult{openPort(22, "ssh", "")}}}
	if got, want := CompactMessageOf(e).Body, "Ports: 22 · open: 22/tcp ssh"; got != want {
		t.Errorf("body = %q, want %q", got, want)
	}
}

func TestCompactMessages(t *testing.T) {
	seven := []scan.PortResult{
		openPort(21, "ftp", ""), openPort(22, "ssh", "OpenSSH 9.2"), openPort(25, "smtp", ""),
		openPort(80, "http", ""), openPort(110, "pop3", ""), openPort(143, "imap", ""), openPort(443, "https", ""),
	}
	withActions := func(e *event.Event, a ...string) *event.Event { e.Actions = a; return e }
	of := func(k event.Kind, summary string, actions ...string) *event.Event {
		return &event.Event{Kind: k, Severity: event.Medium, Title: "t", Summary: summary, Actions: actions}
	}
	tests := []struct {
		name string
		e    *event.Event
		want string
	}{
		{"login", of(event.SSHLogin, "User: alice\nMethod: publickey\nKey: SHA256:abc"), ""},
		{"report one port", withActions(scanEvent("443", openPort(443, "https", "")),
			"ban failed (fail2ban jail netmore): ban 203.0.113.7: fail2ban-client: exit status 255"),
			"Ports: 443 · open: 443/tcp https · ban failed (fail2ban jail netmore)"},
		{"report many open", scanEvent("top 1000", seven...),
			"Ports: top 1000 · open: 21/tcp ftp, 22/tcp ssh, 25/tcp smtp, 80/tcp http, 110/tcp pop3, +2 more"},
		{"report nothing open", scanEvent("1-200"), "Ports: 1-200 · nothing open"},
		{"report open|filtered", scanEvent("1-200",
			scan.PortResult{Port: 22, Proto: "tcp", State: "open|filtered", Service: "ssh"},
			scan.PortResult{Port: 80, Proto: "tcp", State: "open|filtered", Service: "http"}),
			"Ports: 1-200 · open|filtered: 22/tcp ssh, 80/tcp http"},
		{"report open|filtered many", scanEvent("1-200",
			scan.PortResult{Port: 1, Proto: "udp", State: "open|filtered"}, scan.PortResult{Port: 2, Proto: "udp", State: "open|filtered"},
			scan.PortResult{Port: 3, Proto: "udp", State: "open|filtered"}, scan.PortResult{Port: 4, Proto: "udp", State: "open|filtered"},
			scan.PortResult{Port: 5, Proto: "udp", State: "open|filtered"}, scan.PortResult{Port: 6, Proto: "udp", State: "open|filtered"}),
			"Ports: 1-200 · open|filtered: 1/udp, 2/udp, 3/udp, 4/udp, 5/udp, +1 more"},
		{"report open wins over open|filtered", scanEvent("1-200", openPort(22, "ssh", ""),
			scan.PortResult{Port: 80, Proto: "tcp", State: "open|filtered", Service: "http"}),
			"Ports: 1-200 · open: 22/tcp ssh"},
		{"report no ports probed", scanEvent(""), ""},
		{"report without scan", of(event.ScanReport, "", "banned via crowdsec"), "banned via crowdsec"},
		{"bruteforce", withActions(&event.Event{
			Kind: event.SSHBruteforce, Title: "t",
			SSH: &sshmon.Finding{Users: map[string]int{"root": 9, "admin": 4, "test": 2, "oracle": 1, "pi": 1}},
		}, "banned via fail2ban jail netmore"),
			"Users: root×9, admin×4, test×2 (+2 more) · banned via fail2ban jail netmore"},
		{"bruteforce without finding", of(event.SSHBruteforce, ""), ""},
		{"verdict", of(event.ScanVerdict, "long text", "banned"), ""},
		{"alert", of(event.ScanAlert, "Source: x", "banned via fail2ban jail netmore"), "banned via fail2ban jail netmore"},
		{"probe", of(event.SSHProbe, "x", "not banned: trusted or local address"), "not banned"},
		{"return", of(event.ScanReturn, "x", "not banned: trusted or local address"), "not banned"},
		{"setup warning", &event.Event{Kind: event.SetupWarning, Title: "t", Summary: "- one\n- two", Details: "[x.y]\nfix"}, "- one\n- two"},
		{"test", of(event.Test, "If you can read this, notifications work.\nThis is what a notification looks like."),
			"If you can read this, notifications work."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := CompactMessageOf(tc.e)
			if m.Body != tc.want {
				t.Errorf("Body = %q, want %q", m.Body, tc.want)
			}
			full := MessageOf(tc.e)
			if m.Title != full.Title || m.Severity != full.Severity || m.Kind != full.Kind || m.Event != tc.e {
				t.Errorf("identity fields differ: %+v vs %+v", m, full)
			}
			if m.Details != "" {
				t.Errorf("Details = %q, want empty", m.Details)
			}
		})
	}
}

func TestFullScanAlertIsShort(t *testing.T) {
	e := &event.Event{
		Kind: event.ScanAlert, Severity: event.High, Source: "198.51.100.23", Title: "Scan",
		Origin:  &event.Origin{IP: "198.51.100.23", ReverseDNS: []string{"scanner.example.net"}},
		Summary: "Source: 198.51.100.23 (scanner.example.net)\nTool: nmap", Details: "recon",
		Actions: []string{"banned via fail2ban jail netmore"},
	}
	m := MessageOf(e)
	if want := "Source: 198.51.100.23 (scanner.example.net)\nActions: banned via fail2ban jail netmore"; m.Body != want || m.Details != "" {
		t.Errorf("Body = %q, Details = %q", m.Body, m.Details)
	}
	e.Origin = nil
	if m := MessageOf(e); m.Body != "Source: 198.51.100.23\nActions: banned via fail2ban jail netmore" {
		t.Errorf("Body without origin = %q", m.Body)
	}
	e.Actions = nil
	if m := MessageOf(e); m.Body != "Source: 198.51.100.23" {
		t.Errorf("Body without actions = %q", m.Body)
	}

	r := MessageOf(sample())
	if !strings.Contains(r.Body, "Tool: nmap") || r.Details == "" {
		t.Errorf("scan_report must stay full: %+v", r)
	}
}

func TestEmptyBodyUsesTitleAsMessage(t *testing.T) {
	const title = "[MEDIUM] SSH login: alice from 203.0.113.7 (publickey)"
	m := Message{Title: title, Severity: event.Medium}
	send := func(t *testing.T, c TargetConfig) (*capture, string) {
		t.Helper()
		var cp capture
		c.URL = cp.server(t).URL
		r, err := Build(c, event.Info, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Notifier.Send(context.Background(), m); err != nil {
			t.Fatal(err)
		}
		return &cp, cp.body[0]
	}

	cp, body := send(t, TargetConfig{Type: "ntfy", Topic: "alerts"})
	if body != title || cp.reqs[0].Header.Get("Title") != "" {
		t.Errorf("ntfy body %q, Title header %q", body, cp.reqs[0].Header.Get("Title"))
	}
	_, body = send(t, TargetConfig{Type: "pushover", Token: "tok", UserKey: "usr"})
	if f := formBody(t, body); f.Get("message") != title || f.Has("title") {
		t.Errorf("pushover form %v", f)
	}
	_, body = send(t, TargetConfig{Type: "gotify", Token: "tok"})
	if j := jsonBody(t, body); j["message"] != title || j["title"] != nil {
		t.Errorf("gotify payload %v", j)
	}
	if _, ok := jsonBody(t, body)["title"]; ok {
		t.Error("gotify payload has a title key")
	}
	_, body = send(t, TargetConfig{Type: "apprise", Key: "k"})
	j := jsonBody(t, body)
	if _, ok := j["title"]; ok || j["body"] != title {
		t.Errorf("apprise payload %v", j)
	}
}
