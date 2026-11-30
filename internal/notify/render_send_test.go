package notify

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

var chatTargets = []TargetConfig{
	{Type: "ntfy", Topic: "t"}, {Type: "ntfy", Topic: "t", Markdown: ptr(false)},
	{Type: "gotify", Token: "gt"}, {Type: "gotify", Token: "gt", Markdown: ptr(false)},
	{Type: "discord"}, {Type: "slack"}, {Type: "mattermost"}, {Type: "rocketchat"}, {Type: "googlechat"},
	{Type: "telegram", Token: "1:a", ChatID: "1"}, {Type: "matrix", Token: "t", Room: "!r:example.org"}, {Type: "teams"},
	{Type: "zulip", Username: "b@zulip.example", Token: "k", Channel: "s"},
	{Type: "pushover", Token: "t", UserKey: "u"}, {Type: "pushbullet", Token: "t"}, {Type: "signal", From: "+1", To: []string{"+2"}},
	{Type: "apprise", Key: "k"}, {Type: "apprise", Key: "k", Markdown: ptr(true)},
}

// deliverTo sends e to a target the way the dispatcher does and returns the
// text it received.
func deliverTo(t *testing.T, tc TargetConfig, e *event.Event) string {
	t.Helper()
	var c capture
	tc.URL = c.server(t).URL
	r, err := Build(tc, event.Info, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Notifier.Send(context.Background(), r.message(e)); err != nil {
		t.Fatalf("%s: %v", tc.Type, err)
	}
	b := c.body[0]
	switch tc.Type {
	case "ntfy":
		return b
	case "zulip", "pushover":
		f, _ := url.ParseQuery(b)
		return f.Get("content") + f.Get("message")
	case "teams":
		return texts(b)
	}
	m := jsonBody(t, b)
	for _, k := range []string{"text", "content", "body", "message"} {
		if s, ok := m[k].(string); ok {
			return s
		}
	}
	t.Fatalf("%s: no text in %s", tc.Type, b)
	return ""
}

func TestBulletsSuitEachTarget(t *testing.T) {
	for _, tc := range chatTargets {
		md := false
		switch tc.Type {
		case "ntfy", "gotify":
			md = tc.Markdown == nil
		case "apprise":
			md = tc.Markdown != nil
		case "discord", "mattermost", "rocketchat", "zulip":
			md = true
		}
		got := deliverTo(t, tc, fullScan())
		want := "• 22/tcp  OpenSSH 9.7"
		if md {
			want = "* 22/tcp  OpenSSH 9.7"
		}
		if !strings.Contains(got, want) || md && strings.Contains(got, "•") {
			t.Errorf("%s (markdown %v): %q", tc.Type, md, got)
		}
		if strings.Contains(got, "recon") {
			t.Errorf("%s carries the raw reconstruction: %q", tc.Type, got)
		}
	}
}

// The raw reconstruction stays available to programs and incident tools.
func TestDetailsKept(t *testing.T) {
	for _, tc := range []TargetConfig{{Type: "webhook"}, {Type: "pagerduty", RoutingKey: "k"}, {Type: "opsgenie", Token: "k"}} {
		var c capture
		tc.URL = c.server(t).URL
		r, err := Build(tc, event.Info, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Notifier.Send(context.Background(), r.message(fullScan())); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(c.body[0], "recon") {
			t.Errorf("%s: %s", tc.Type, c.body[0])
		}
	}
	r, err := Build(TargetConfig{Type: "command", Command: []string{"true"}}, event.Info, false)
	if err != nil || r.message(fullScan()).Details != "recon" {
		t.Errorf("command: %v", err)
	}
}

// biggest fills every list of a message with as much as it can hold.
func biggest() *event.Event {
	e := fullScan()
	long := strings.Repeat("&<", 200)
	e.Scan.Requests, e.Scan.Command = nil, long
	for range 50 {
		e.Scan.Requests = append(e.Scan.Requests, long)
	}
	e.Scan.Targets[0].Ports = nil
	for i := range 100 {
		e.Scan.Targets[0].Ports = append(e.Scan.Targets[0].Ports, scan.PortResult{Port: uint16(i), Proto: "tcp", State: "open", Version: long})
		e.Scan.Decoys = append(e.Scan.Decoys, netip.MustParseAddr("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"))
	}
	e.Origin.ReverseDNS, e.Origin.ASOrg, e.Origin.City, e.Origin.Country, e.Origin.Network = []string{long}, long, long, long, long
	return e
}

func TestBiggestMessageFits(t *testing.T) {
	limits := map[string]int{"ntfy": 4096, "discord": 2000, "slack": 4000, "telegram": 4096, "rocketchat": 5000, "googlechat": 4096, "mattermost": 16383, "zulip": 10000, "pushover": 1024}
	for _, tc := range chatTargets {
		got := deliverTo(t, tc, biggest())
		n := utf8.RuneCountInString(got)
		if tc.Type == "telegram" {
			if !utf8.ValidString(got) || strings.Contains(got, "<b>") != strings.Contains(got, "</b>") {
				t.Errorf("telegram: broken HTML")
			}
		}
		if l := limits[tc.Type]; l > 0 && n > l {
			t.Errorf("%s: %d characters, limit %d", tc.Type, n, l)
		}
		if n < 500 {
			t.Errorf("%s: message lost: %q", tc.Type, got)
		}
	}
}

// What the remote side chose keeps no markup through the layouts either.
func TestRenderedRemoteTextIsNeutralised(t *testing.T) {
	const evil = "@everyone @all [x](https://evil.example) <!channel> <https://evil.example|y> [a][b] ```"
	scanEv := fullScan()
	scanEv.Scan.Requests = []string{"GET /" + evil}
	scanEv.Scan.Targets[0].Ports[0].Version = evil
	scanEv.Origin.ReverseDNS = []string{evil}
	brute := sshEvent(event.SSHBruteforce, event.High, sshmon.Finding{Users: map[string]int{evil: 3}})
	login := sshEvent(event.SSHLogin, event.High, sshmon.Finding{Entry: sshmon.Entry{User: evil}})
	verdict := followupEvent(event.ScanVerdict)
	verdict.Followup.Entries[2].Samples = []string{evil}
	for _, e := range []*event.Event{scanEv, brute, login, verdict} {
		for _, tc := range chatTargets {
			var bad []string
			switch tc.Type {
			case "slack", "googlechat":
				bad = []string{"<!channel>", "<https"}
			case "telegram", "matrix":
				bad = []string{"@everyone", "@all"}
			case "mattermost", "rocketchat", "zulip":
				bad = []string{"@everyone", "@all", "](", "][", "<https", "```"}
			case "ntfy", "gotify", "apprise":
				if tc.Type == "apprise" && tc.Markdown == nil || tc.Type != "apprise" && tc.Markdown != nil {
					continue
				}
				bad = []string{"](", "][", "<https", "```"}
			case "discord", "teams":
				bad = []string{"](", "][", "<https", "```"}
			}
			got := deliverTo(t, tc, e)
			for _, b := range bad {
				if strings.Contains(got, b) {
					t.Errorf("%s %s: %q in %q", tc.Type, e.Kind, b, got)
				}
			}
		}
	}
}
