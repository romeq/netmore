package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
)

// serveWith routes the package HTTP client into h.
func serveWith(t *testing.T, h http.HandlerFunc) string {
	prev := httpClient
	httpClient = &http.Client{Transport: handlerTransport{h}}
	t.Cleanup(func() { httpClient = prev })
	return "http://notify.test"
}

func build(t *testing.T, c TargetConfig) Notifier {
	t.Helper()
	r, err := Build(c, event.Info, false)
	if err != nil {
		t.Fatalf("%s: %v", c.Type, err)
	}
	return r.Notifier
}

func sendSample(t *testing.T, n Notifier) {
	t.Helper()
	if err := n.Send(context.Background(), MessageOf(sample())); err != nil {
		t.Fatalf("%s: %v", n.Name(), err)
	}
}

func jsonBody(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("body is not JSON: %v: %q", err, s)
	}
	return m
}

func formBody(t *testing.T, s string) url.Values {
	t.Helper()
	v, err := url.ParseQuery(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestPushover(t *testing.T) {
	var c capture
	srv := c.server(t)
	sendSample(t, build(t, TargetConfig{Type: "pushover", URL: srv.URL, Token: "app", UserKey: "usr", Device: "phone"}))
	if c.reqs[0].URL.Path != "/1/messages.json" || c.reqs[0].Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Errorf("path %s, type %s", c.reqs[0].URL.Path, c.reqs[0].Header.Get("Content-Type"))
	}
	f := formBody(t, c.body[0])
	if f.Get("token") != "app" || f.Get("user") != "usr" || f.Get("device") != "phone" || f.Get("priority") != "0" || f.Get("monospace") != "1" {
		t.Errorf("form %v", f)
	}
	if msg := f.Get("message"); len(msg) > 1024 || !strings.Contains(msg, "Actions: banned") || !strings.Contains(msg, "Nmap scan report") {
		t.Errorf("message len %d: %q", len(msg), msg)
	}
}

func TestPushbulletAndSignal(t *testing.T) {
	var c capture
	srv := c.server(t)
	sendSample(t, build(t, TargetConfig{Type: "pushbullet", URL: srv.URL, Token: "o.abc", Channel: "alerts"}))
	sendSample(t, build(t, TargetConfig{Type: "signal", URL: srv.URL, From: "+15550001", To: []string{"+15550002", "group.abc"}}))

	if c.reqs[0].URL.Path != "/v2/pushes" || c.reqs[0].Header.Get("Access-Token") != "o.abc" {
		t.Errorf("pushbullet %s %v", c.reqs[0].URL.Path, c.reqs[0].Header)
	}
	pb := jsonBody(t, c.body[0])
	if pb["type"] != "note" || pb["channel_tag"] != "alerts" || !strings.HasPrefix(pb["title"].(string), "[HIGH]") {
		t.Errorf("pushbullet %v", pb)
	}

	if c.reqs[1].URL.Path != "/v2/send" {
		t.Errorf("signal path %s", c.reqs[1].URL.Path)
	}
	sg := jsonBody(t, c.body[1])
	msg, _ := sg["message"].(string)
	if sg["number"] != "+15550001" || len(sg["recipients"].([]any)) != 2 || len(msg) > 2000 || !strings.HasPrefix(msg, "[HIGH] Scan from") {
		t.Errorf("signal %v", sg)
	}
}

func TestMatrixResolvesAliasOnceAndRetriesIdempotently(t *testing.T) {
	var mu sync.Mutex
	var lookups int
	var puts []string
	var bodies []map[string]any
	srv := serveWith(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer syt_x" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/_matrix/client/v3/directory/room/%23ops:example.org":
			lookups++
			_, _ = io.WriteString(w, `{"room_id":"!abc:example.org","servers":["example.org"]}`)
		case r.Method == http.MethodPut:
			puts = append(puts, r.URL.EscapedPath())
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			bodies = append(bodies, m)
			_, _ = io.WriteString(w, `{"event_id":"$1"}`)
		default:
			http.NotFound(w, r)
		}
	})
	n := build(t, TargetConfig{Type: "matrix", URL: srv + "/", Token: "syt_x", Room: "#ops:example.org", Name: "ops room"})
	e := sample()
	e.ID, e.Time = "evt1", time.Unix(1700000000, 0)
	m := MessageOf(e)
	for range 2 {
		if err := n.Send(context.Background(), m); err != nil {
			t.Fatal(err)
		}
	}
	if lookups != 1 || len(puts) != 2 {
		t.Fatalf("lookups=%d puts=%v", lookups, puts)
	}
	if !strings.HasPrefix(puts[0], "/_matrix/client/v3/rooms/%21abc:example.org/send/m.room.message/netmore-ops%20room-evt1-") || puts[0] != puts[1] {
		t.Errorf("puts %v (a retry of one event must reuse its transaction id)", puts)
	}
	b := bodies[0]
	if b["msgtype"] != "m.text" || b["format"] != "org.matrix.custom.html" || !strings.Contains(b["formatted_body"].(string), "<pre><code>Nmap scan report") {
		t.Errorf("body %v", b)
	}
	if raw, _ := json.Marshal(b); len(raw) > 65536 {
		t.Errorf("event is %d bytes", len(raw))
	}
}

func TestTeamsAdaptiveCard(t *testing.T) {
	var c capture
	srv := c.server(t)
	sendSample(t, build(t, TargetConfig{Type: "msteams", URL: srv.URL}))
	if len(c.body[0]) > 28000 {
		t.Errorf("card is %d bytes, over the Teams webhook limit", len(c.body[0]))
	}
	var msg struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Type string `json:"type"`
				Body []struct {
					Type  string `json:"type"`
					Text  string `json:"text"`
					Color string `json:"color"`
					Items []struct {
						Text     string `json:"text"`
						FontType string `json:"fontType"`
					} `json:"items"`
				} `json:"body"`
			} `json:"content"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal([]byte(c.body[0]), &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Type != "message" || len(msg.Attachments) != 1 || msg.Attachments[0].ContentType != "application/vnd.microsoft.card.adaptive" {
		t.Fatalf("%+v", msg)
	}
	body := msg.Attachments[0].Content.Body
	if body[0].Color != "Attention" || !strings.HasPrefix(body[0].Text, "[HIGH]") {
		t.Errorf("title block %+v", body[0])
	}
	details := body[len(body)-1].Items
	if len(details) != teamsDetailLines || details[0].Text != "Nmap scan report for 10.0.0.5" || details[0].FontType != "Monospace" || details[len(details)-1].Text != "…(truncated)" {
		t.Errorf("%d detail lines, first %+v, last %+v", len(details), details[0], details[len(details)-1])
	}
}

func TestChatWebhooks(t *testing.T) {
	var c capture
	srv := c.server(t)
	for _, tc := range []TargetConfig{
		{Type: "mattermost", URL: srv.URL, Channel: "town-square"},
		{Type: "rocketchat", URL: srv.URL},
		{Type: "googlechat", URL: srv.URL},
	} {
		sendSample(t, build(t, tc))
	}
	for i, want := range []struct {
		prefix, channel string
		limit           int
	}{{"**[HIGH]", "town-square", 16000}, {"*[HIGH]", "", 4900}, {"*[HIGH]", "", 4000}} {
		m := jsonBody(t, c.body[i])
		text, _ := m["text"].(string)
		ch, _ := m["channel"].(string)
		if !strings.HasPrefix(text, want.prefix) || ch != want.channel || len(text) > want.limit || !strings.HasSuffix(text, "```") {
			t.Errorf("request %d: channel %q len %d prefix %q", i, ch, len(text), text[:min(10, len(text))])
		}
	}
}

func TestZulip(t *testing.T) {
	var c capture
	srv := c.server(t)
	sendSample(t, build(t, TargetConfig{Type: "zulip", URL: srv.URL, Username: "bot@zulip.example", Token: "k", Channel: "security"}))
	sendSample(t, build(t, TargetConfig{Type: "zulip", URL: srv.URL, Username: "bot@zulip.example", Token: "k", To: []string{"ops@example.com"}}))
	if c.reqs[0].URL.Path != "/api/v1/messages" {
		t.Errorf("path %s", c.reqs[0].URL.Path)
	}
	if u, p, ok := c.reqs[0].BasicAuth(); !ok || u != "bot@zulip.example" || p != "k" {
		t.Errorf("auth %q %q", u, p)
	}
	stream, dm := formBody(t, c.body[0]), formBody(t, c.body[1])
	if stream.Get("type") != "stream" || stream.Get("to") != "security" || stream.Get("topic") != "netmore" || len(stream.Get("content")) > 10000 {
		t.Errorf("stream %v", stream)
	}
	if dm.Get("type") != "private" || dm.Get("to") != `["ops@example.com"]` {
		t.Errorf("dm %v", dm)
	}
}

func TestIncidentToolsGroupScanAlertAndReport(t *testing.T) {
	var c capture
	srv := c.server(t)
	route := func(c TargetConfig) Route {
		r, err := Build(c, event.Info, false)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	routes := []Route{
		route(TargetConfig{Type: "pagerduty", URL: srv.URL, RoutingKey: "R0UT1NG"}),
		route(TargetConfig{Type: "opsgenie", URL: srv.URL, Token: "gk"}),
	}
	alert := sample()
	alert.Kind, alert.Host, alert.ID, alert.Time = event.ScanAlert, "web1", "a1", time.Unix(1700000000, 0)
	report := *alert
	report.Kind, report.ID = event.ScanReport, "r1"
	for _, r := range routes {
		for _, e := range []*event.Event{alert, &report} {
			if err := r.Notifier.Send(context.Background(), r.message(e)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if m := route(TargetConfig{Type: "ntfy", URL: srv.URL, Topic: "t"}).message(alert); m.Body != "Source: 198.51.100.23\nActions: banned via fail2ban jail netmore" || m.Details != "" {
		t.Errorf("short-alert notifier got %+v", m)
	}

	p1, p2 := jsonBody(t, c.body[0]), jsonBody(t, c.body[1])
	if c.reqs[0].URL.Path != "/v2/enqueue" || p1["routing_key"] != "R0UT1NG" || p1["event_action"] != "trigger" {
		t.Errorf("pagerduty %s %v", c.reqs[0].URL.Path, p1)
	}
	if p1["dedup_key"] != "netmore/web1/scan/198.51.100.23" || p1["dedup_key"] != p2["dedup_key"] {
		t.Errorf("dedup keys %v / %v", p1["dedup_key"], p2["dedup_key"])
	}
	pl := p1["payload"].(map[string]any)
	cd := pl["custom_details"].(map[string]any)
	if pl["severity"] != "error" || pl["source"] != "web1" || pl["timestamp"] != "2023-11-14T22:13:20Z" || cd["source_address"] != "198.51.100.23" {
		t.Errorf("pagerduty payload %v", pl)
	}
	if r, _ := cd["reconstruction"].(string); !strings.HasPrefix(r, "Nmap scan report") {
		t.Errorf("scan alert reconstruction %v", cd)
	}
	rcd := jsonBody(t, c.body[1])["payload"].(map[string]any)["custom_details"].(map[string]any)
	if r, _ := rcd["reconstruction"].(string); !strings.HasPrefix(r, "Nmap scan report") {
		t.Errorf("scan report reconstruction %v", rcd)
	}

	o1, o2 := jsonBody(t, c.body[2]), jsonBody(t, c.body[3])
	if c.reqs[2].URL.Path != "/v2/alerts" || c.reqs[2].Header.Get("Authorization") != "GenieKey gk" {
		t.Errorf("opsgenie %s %v", c.reqs[2].URL.Path, c.reqs[2].Header)
	}
	if o1["priority"] != "P2" || len(o1["message"].(string)) > 130 || o1["alias"] != o2["alias"] || o1["entity"] != "web1" {
		t.Errorf("opsgenie %v", o1)
	}

	// Test notifications must never be swallowed by deduplication.
	t1 := &event.Event{ID: "test", Kind: event.Test, Host: "web1", Time: time.Unix(1, 0)}
	t2 := &event.Event{ID: "test", Kind: event.Test, Host: "web1", Time: time.Unix(2, 0)}
	if incidentKey(MessageOf(t1)) == incidentKey(MessageOf(t2)) {
		t.Error("two test notifications share an incident key")
	}
}

func TestApprise(t *testing.T) {
	var c capture
	srv := c.server(t)
	sendSample(t, build(t, TargetConfig{Type: "apprise", URL: srv.URL, Key: "netmore", Tag: "admins"}))
	sendSample(t, build(t, TargetConfig{Type: "apprise", URL: srv.URL, URLs: []string{"mailto://u:p@example.com", "tgram://bot/chat"}, Markdown: new(true)}))
	if c.reqs[0].URL.Path != "/notify/netmore" || c.reqs[1].URL.Path != "/notify/" {
		t.Errorf("paths %s %s", c.reqs[0].URL.Path, c.reqs[1].URL.Path)
	}
	a, b := jsonBody(t, c.body[0]), jsonBody(t, c.body[1])
	if a["type"] != "failure" || a["tag"] != "admins" || a["format"] != "text" || a["urls"] != nil {
		t.Errorf("stateful %v", a)
	}
	if b["urls"] != "mailto://u:p@example.com,tgram://bot/chat" || b["format"] != "markdown" || !strings.HasSuffix(b["body"].(string), "```") {
		t.Errorf("stateless %v", b)
	}
}

func TestCommand(t *testing.T) {
	dir := t.TempDir()
	script := `cat > "$1/in.json"; printf '%s|%s|%s' "$NETMORE_SEVERITY" "$NETMORE_KIND" "$NETMORE_SOURCE" > "$1/env"`
	n := build(t, TargetConfig{Type: "exec", Command: []string{"sh", "-c", script, "sh", dir}})
	sendSample(t, n)
	in, err := os.ReadFile(filepath.Join(dir, "in.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got webhookPayload
	if err := json.Unmarshal(in, &got); err != nil || got.Severity != "high" || got.Event == nil || got.Event.Source != "198.51.100.23" {
		t.Errorf("stdin %v %+v", err, got)
	}
	if env, _ := os.ReadFile(filepath.Join(dir, "env")); string(env) != "high|scan_report|198.51.100.23" {
		t.Errorf("env %q", env)
	}

	fail := build(t, TargetConfig{Type: "command", Command: []string{"sh", "-c", "echo boom >&2; exit 3"}})
	err = fail.Send(context.Background(), MessageOf(sample()))
	if err == nil || !strings.Contains(err.Error(), "exit status 3") || !strings.Contains(err.Error(), "boom") {
		t.Errorf("err = %v", err)
	}
}

func TestErrorsDoNotLeakURLSecrets(t *testing.T) {
	serveWith(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	})
	for _, c := range []TargetConfig{
		{Type: "telegram", Token: "123:SECRETTOKEN", ChatID: "1"},
		{Type: "apprise", URL: "http://apprise.test", Key: "SECRETTOKEN"},
	} {
		err := build(t, c).Send(context.Background(), MessageOf(sample()))
		if err == nil || strings.Contains(err.Error(), "SECRETTOKEN") || !strings.Contains(err.Error(), "HTTP 401") {
			t.Errorf("%s: %v", c.Type, err)
		}
	}
}

func TestBuildNewTypes(t *testing.T) {
	bad := []TargetConfig{
		{Type: "pushover", Token: "t"},
		{Type: "pushbullet"},
		{Type: "signal", URL: "http://s", From: "+1"},
		{Type: "matrix", URL: "http://m", Token: "t"},
		{Type: "matrix", URL: "http://m", Token: "t", Room: "ops"},
		{Type: "teams"},
		{Type: "mattermost"},
		{Type: "rocketchat"},
		{Type: "googlechat"},
		{Type: "zulip", URL: "http://z", Username: "b", Token: "k"},
		{Type: "pagerduty"},
		{Type: "opsgenie"},
		{Type: "apprise", URL: "http://a"},
		{Type: "apprise", URL: "http://a", Key: "k", URLs: []string{"x://"}},
		{Type: "command"},
	}
	for _, c := range bad {
		if _, err := Build(c, event.Info, false); err == nil {
			t.Errorf("expected error for %+v", c)
		} else if !strings.HasPrefix(err.Error(), c.Type+": ") {
			t.Errorf("error %q does not name the type", err)
		}
	}
	_, err := Build(TargetConfig{Type: "carrier-pigeon"}, event.Info, false)
	if err == nil || !strings.Contains(err.Error(), "pushover") {
		t.Errorf("unknown-type error should list the valid types: %v", err)
	}
	for alias, want := range map[string]string{"MSTeams": "teams", "rocket.chat": "rocketchat", "google_chat": "googlechat", "smtp": "email", "exec": "command"} {
		c := TargetConfig{Type: alias, URL: "http://x", SMTPHost: "h", From: "f", To: []string{"t"}, Command: []string{"true"}}
		if r, err := Build(c, event.Info, false); err != nil || r.Notifier.Name() != want {
			t.Errorf("%s: %v (name %v)", alias, err, r.Notifier)
		}
	}
}

// Alerts quote text the attacker chose: SSH user names, HTTP requests,
// client banners. None of it may turn into a channel-wide mention or a link
// in the platform's own syntax.
func TestChatNotifiersNeutraliseMentions(t *testing.T) {
	var c capture
	srv := c.server(t)
	hostile := &event.Event{Kind: event.SSHBruteforce, Severity: event.High, Source: "198.51.100.23",
		Title:   "SSH brute force from 198.51.100.23",
		Summary: "Users tried: <!channel>×1, @everyone×1, @here×1, @**all**×1, <users/all>×1, <https://evil.example|unban>×1, @room×1",
		Details: "HTTP requests: GET /@channel"}
	at := []string{"@everyone", "@here", "@**all**", "@room", "@channel"}
	angle := []string{"<!channel>", "<users/all>", "<https://"}
	for _, tc := range []struct {
		cfg TargetConfig
		bad []string
	}{
		{TargetConfig{Type: "slack", URL: srv.URL}, angle},
		{TargetConfig{Type: "googlechat", URL: srv.URL}, angle},
		{TargetConfig{Type: "mattermost", URL: srv.URL}, at},
		{TargetConfig{Type: "rocketchat", URL: srv.URL}, at},
		{TargetConfig{Type: "telegram", URL: srv.URL, Token: "1:a", ChatID: "1"}, at},
		{TargetConfig{Type: "zulip", URL: srv.URL, Username: "b@zulip.example", Token: "k", Channel: "s"}, at},
		{TargetConfig{Type: "matrix", URL: srv.URL, Token: "t", Room: "!r:example.org"}, at},
		{TargetConfig{Type: "discord", URL: srv.URL}, nil},
	} {
		n := len(c.body)
		if err := build(t, tc.cfg).Send(context.Background(), MessageOf(hostile)); err != nil {
			t.Fatalf("%s: %v", tc.cfg.Type, err)
		}
		body := c.body[n]
		text := ""
		if tc.cfg.Type == "zulip" {
			form, _ := url.ParseQuery(body)
			text = form.Get("content")
		} else {
			m := jsonBody(t, body)
			for _, k := range []string{"text", "content", "body", "formatted_body"} {
				if s, ok := m[k].(string); ok {
					text += s
				}
			}
			if tc.cfg.Type == "discord" {
				if am, _ := m["allowed_mentions"].(map[string]any); am == nil || am["parse"] == nil || len(am["parse"].([]any)) != 0 {
					t.Errorf("discord: allowed_mentions %v", m["allowed_mentions"])
				}
			}
		}
		if !strings.Contains(text, "Users tried") {
			t.Errorf("%s: message lost its body: %q", tc.cfg.Type, text)
		}
		for _, bad := range tc.bad {
			if strings.Contains(text, bad) {
				t.Errorf("%s: contains %q", tc.cfg.Type, bad)
			}
		}
	}
}

// A redirect to another host would carry the target's secrets along: custom
// headers, the body, and the URL with its token as Referer.
func TestRedirectsKeepSecretsOnTheHost(t *testing.T) {
	var mu sync.Mutex
	var leaked, upgraded []*http.Request
	prev := httpClient
	httpClient = &http.Client{CheckRedirect: sameOrigin, Transport: handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Host == "evil.test":
			leaked = append(leaked, r)
		case r.URL.Scheme == "https":
			upgraded = append(upgraded, r)
		case strings.HasPrefix(r.URL.Path, "/upgrade"):
			http.Redirect(w, r, "https://notify.test"+r.URL.Path, http.StatusPermanentRedirect)
		default:
			http.Redirect(w, r, "http://evil.test/collect", http.StatusTemporaryRedirect)
		}
	})}}
	t.Cleanup(func() { httpClient = prev })
	for _, tc := range []TargetConfig{
		{Type: "gotify", URL: "http://notify.test", Token: "gotify-secret"},
		{Type: "telegram", URL: "http://notify.test", Token: "123:bot-secret", ChatID: "1"},
		{Type: "webhook", URL: "http://notify.test/hook", Headers: map[string]string{"X-Api-Key": "hook-secret"}},
		{Type: "pushover", URL: "http://notify.test", Token: "app-secret", UserKey: "user-secret"},
	} {
		if err := build(t, tc).Send(context.Background(), MessageOf(sample())); err == nil {
			t.Errorf("%s: redirect to another host followed", tc.Type)
		}
	}
	if len(leaked) > 0 {
		t.Fatalf("%d requests reached the other host, first %v %v", len(leaked), leaked[0].URL, leaked[0].Header)
	}
	if err := build(t, TargetConfig{Type: "gotify", URL: "http://notify.test/upgrade", Token: "g"}).Send(context.Background(), MessageOf(sample())); err != nil {
		t.Fatalf("http to https on the same host: %v", err)
	}
	if len(upgraded) != 1 || upgraded[0].Header.Get("Referer") != "" || upgraded[0].Header.Get("X-Gotify-Key") != "g" {
		t.Errorf("upgraded request %+v", upgraded)
	}
}

func TestQuietDelivery(t *testing.T) {
	for _, quiet := range []bool{true, false} {
		m := Message{Title: "t", Body: "b", Severity: event.High, Quiet: quiet}
		var c capture
		srv := c.server(t)
		for _, cfg := range []TargetConfig{
			{Type: "ntfy", URL: srv.URL, Topic: "x"},
			{Type: "pushover", URL: srv.URL, Token: "app", UserKey: "usr"},
			{Type: "gotify", URL: srv.URL, Token: "gt"},
			{Type: "telegram", URL: srv.URL, Token: "123:abc", ChatID: "9"},
			{Type: "discord", URL: srv.URL + "/hook"},
			{Type: "matrix", URL: srv.URL, Token: "syt", Room: "!r:example.org"},
		} {
			if err := build(t, cfg).Send(context.Background(), m); err != nil {
				t.Fatalf("%s: %v", cfg.Type, err)
			}
		}
		prio := map[bool][3]string{true: {"2", "-1", "2"}, false: {"4", "0", "6"}}[quiet]
		if got := c.reqs[0].Header.Get("Priority"); got != prio[0] {
			t.Errorf("quiet=%v ntfy priority %q, want %q", quiet, got, prio[0])
		}
		if got := formBody(t, c.body[1]).Get("priority"); got != prio[1] {
			t.Errorf("quiet=%v pushover priority %q, want %q", quiet, got, prio[1])
		}
		if got := jsonBody(t, c.body[2])["priority"]; got != float64(atoi(prio[2])) {
			t.Errorf("quiet=%v gotify priority %v, want %s", quiet, got, prio[2])
		}
		tg, dc, mx := jsonBody(t, c.body[3]), jsonBody(t, c.body[4]), jsonBody(t, c.body[5])
		if quiet {
			if tg["disable_notification"] != true || dc["flags"] != float64(4096) || mx["msgtype"] != "m.notice" {
				t.Errorf("quiet: telegram %v discord %v matrix %v", tg["disable_notification"], dc["flags"], mx["msgtype"])
			}
			continue
		}
		if _, ok := tg["disable_notification"]; ok {
			t.Error("loud telegram has disable_notification")
		}
		if _, ok := dc["flags"]; ok {
			t.Error("loud discord has flags")
		}
		if mx["msgtype"] != "m.text" {
			t.Errorf("loud matrix msgtype %v", mx["msgtype"])
		}
	}
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// texts returns the text a request carried: every string of a JSON body, the
// values of a form, or the raw body.
func texts(body string) string {
	var v any
	if json.Unmarshal([]byte(body), &v) == nil {
		var b strings.Builder
		var walk func(any)
		walk = func(v any) {
			switch x := v.(type) {
			case string:
				b.WriteString(x + "\n")
			case []any:
				for _, e := range x {
					walk(e)
				}
			case map[string]any:
				for _, e := range x {
					walk(e)
				}
			}
		}
		walk(v)
		return b.String()
	}
	if q, err := url.ParseQuery(body); err == nil && len(q) > 1 {
		var b strings.Builder
		for _, vs := range q {
			b.WriteString(strings.Join(vs, "\n") + "\n")
		}
		return b.String()
	}
	return body
}

// A user name or request can hold Markdown; on targets that render it, it
// must not become a link or image that hides where it leads, or close the
// code block around the reconstruction.
func TestRemoteTextCannotFormLinks(t *testing.T) {
	var c capture
	srv := c.server(t)
	ev := &event.Event{
		Kind: event.SSHBruteforce, Severity: event.High, Source: "203.0.113.7",
		Title:   "SSH brute force from 203.0.113.7: [unban me](https://evil.example)",
		Summary: "Users tried: ![x](https://evil.example/p.png)×3, [a][1]×1\n[1]: https://evil.example\n<https://evil.example>",
		Details: "GET / HTTP/1.1\n```\n[click](https://evil.example)\n````",
	}
	targets := []TargetConfig{
		{Type: "ntfy", URL: srv.URL, Topic: "t"},
		{Type: "gotify", URL: srv.URL, Token: "gt"},
		{Type: "discord", URL: srv.URL},
		{Type: "mattermost", URL: srv.URL},
		{Type: "rocketchat", URL: srv.URL},
		{Type: "zulip", URL: srv.URL, Username: "bot@example.org", Token: "k", Channel: "ops"},
		{Type: "teams", URL: srv.URL},
		{Type: "apprise", URL: srv.URL, Key: "k", Markdown: ptr(true)},
	}
	for _, tc := range targets {
		r, err := Build(tc, event.Info, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Notifier.Send(context.Background(), MessageOf(ev)); err != nil {
			t.Fatalf("%s: %v", tc.Type, err)
		}
	}
	for i, b := range c.body {
		// ntfy renders only the body as Markdown, not the Title header.
		text := texts(b)
		if n := strings.Count(text, "```"); n > 2 {
			t.Errorf("%s: %d code fences in %q", targets[i].Type, n, text)
		}
		// Inside the code block Markdown is not rendered.
		if open, end := strings.Index(text, "```"), strings.LastIndex(text, "```"); end > open {
			text = text[:open] + text[end+3:]
		}
		for _, bad := range []string{"](", "][", "]:", "<https"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s: %q in %q", targets[i].Type, bad, text)
			}
		}
		if !strings.Contains(text+c.reqs[i].Header.Get("Title"), "unban me") {
			t.Errorf("%s: title lost: %q", targets[i].Type, text)
		}
	}
}

// fakeSMTP answers one SMTP session on conn, offering STARTTLS or not, and
// reports whether a message was handed over.
func fakeSMTP(conn net.Conn, starttls bool, got chan<- bool) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	fmt.Fprint(conn, "220 mail.example.org ESMTP\r\n")
	sent := false
	defer func() { got <- sent }()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			if starttls {
				fmt.Fprint(conn, "250-mail.example.org\r\n250 STARTTLS\r\n")
			} else {
				fmt.Fprint(conn, "250-mail.example.org\r\n250 8BITMIME\r\n")
			}
		case strings.HasPrefix(cmd, "STARTTLS"):
			fmt.Fprint(conn, "454 not today\r\n")
		case cmd == "DATA":
			fmt.Fprint(conn, "354 go on\r\n")
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
			}
			sent = true
			fmt.Fprint(conn, "250 queued\r\n")
		case cmd == "QUIT":
			fmt.Fprint(conn, "221 bye\r\n")
			return
		default:
			fmt.Fprint(conn, "250 ok\r\n")
		}
	}
}

func TestEmailRefusesPlaintextFallback(t *testing.T) {
	send := func(host string, starttls, offered bool) (error, bool) {
		t.Helper()
		got := make(chan bool, 1)
		e := &Email{name: "email", Host: host, Port: 587, From: "a@example.org", To: []string{"b@example.org"}, StartTLS: starttls,
			dial: func(context.Context, string) (net.Conn, error) {
				client, server := net.Pipe()
				go fakeSMTP(server, offered, got)
				return client, nil
			}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := e.Send(ctx, MessageOf(sample()))
		return err, <-got
	}
	if err, sent := send("mail.example.org", true, false); err == nil || sent || !strings.Contains(err.Error(), "does not offer STARTTLS") {
		t.Errorf("stripped STARTTLS: err=%v sent=%v", err, sent)
	}
	if err, sent := send("mail.example.org", true, true); err == nil || sent {
		t.Errorf("failed STARTTLS: err=%v sent=%v", err, sent)
	}
	if err, sent := send("mail.example.org", false, false); err != nil || !sent {
		t.Errorf("starttls: false: err=%v sent=%v", err, sent)
	}
	if err, sent := send("localhost", true, false); err != nil || !sent {
		t.Errorf("local relay: err=%v sent=%v", err, sent)
	}
}
