package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
)

type capture struct {
	mu   sync.Mutex
	reqs []*http.Request
	body []string
}

type handlerTransport struct{ h http.Handler }

func (ht handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	ht.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

type fakeServer struct{ URL string }

// server routes the package HTTP client straight into a handler, so tests
// need no sockets.
func (c *capture) server(t *testing.T) fakeServer {
	prev := httpClient
	httpClient = &http.Client{Transport: handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.reqs = append(c.reqs, r)
		c.body = append(c.body, string(b))
		c.mu.Unlock()
	})}}
	t.Cleanup(func() { httpClient = prev })
	return fakeServer{URL: "http://notify.test"}
}

func sample() *event.Event {
	return &event.Event{
		Kind: event.ScanReport, Severity: event.High, Source: "198.51.100.23",
		Title:   "Scan from 198.51.100.23: TCP SYN scan (-sS)",
		Summary: "Tool: nmap",
		Details: "Nmap scan report for 10.0.0.5\n" + strings.Repeat("22/tcp open ssh\n", 400),
		Actions: []string{"banned via fail2ban jail netmore"},
	}
}

func TestNtfy(t *testing.T) {
	var c capture
	srv := c.server(t)
	r, err := Build(TargetConfig{URL: srv.URL, Topic: "alerts", Token: "tk_test"}, event.Medium, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Notifier.Send(context.Background(), MessageOf(sample())); err != nil {
		t.Fatal(err)
	}
	req := c.reqs[0]
	if req.URL.Path != "/alerts" || req.Header.Get("Authorization") != "Bearer tk_test" {
		t.Errorf("path=%s auth=%s", req.URL.Path, req.Header.Get("Authorization"))
	}
	if req.Header.Get("Priority") != "4" || req.Header.Get("Markdown") != "yes" || !strings.Contains(req.Header.Get("Tags"), "warning") {
		t.Errorf("headers: %v", req.Header)
	}
	if !strings.HasPrefix(req.Header.Get("Title"), "[HIGH] Scan from") {
		t.Errorf("title: %q", req.Header.Get("Title"))
	}
	body := c.body[0]
	if len(body) > 4096 || !strings.Contains(body, "Actions: banned") || !strings.HasSuffix(body, "\n```") || !strings.Contains(body, "(truncated)") {
		t.Errorf("body len=%d tail=%q", len(body), body[max(0, len(body)-60):])
	}
}

func TestWebhookCarriesEvent(t *testing.T) {
	var c capture
	srv := c.server(t)
	r, _ := Build(TargetConfig{Type: "webhook", URL: srv.URL, Headers: map[string]string{"X-Key": "k"}}, event.Info, false)
	if err := r.Notifier.Send(context.Background(), MessageOf(sample())); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Severity string       `json:"severity"`
		Event    *event.Event `json:"event"`
	}
	if err := json.Unmarshal([]byte(c.body[0]), &got); err != nil {
		t.Fatal(err)
	}
	if got.Severity != "high" || got.Event.Source != "198.51.100.23" || c.reqs[0].Header.Get("X-Key") != "k" {
		t.Errorf("%+v", got)
	}
}

func TestChatPlatformsRespectLimits(t *testing.T) {
	var c capture
	srv := c.server(t)
	for _, tc := range []TargetConfig{
		{Type: "slack", URL: srv.URL},
		{Type: "discord", URL: srv.URL},
		{Type: "telegram", URL: srv.URL, Token: "123:abc", ChatID: "42"},
		{Type: "gotify", URL: srv.URL, Token: "gt"},
	} {
		r, err := Build(tc, event.Info, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Notifier.Send(context.Background(), MessageOf(sample())); err != nil {
			t.Fatalf("%s: %v", tc.Type, err)
		}
	}
	limits := []int{4000, 2000, 4096, 1 << 20}
	for i, b := range c.body {
		var m map[string]any
		_ = json.Unmarshal([]byte(b), &m)
		text, _ := m["text"].(string)
		if text == "" {
			text, _ = m["content"].(string)
		}
		if text == "" {
			text, _ = m["message"].(string)
		}
		if text == "" || len(text) > limits[i] {
			t.Errorf("request %d (%s): len %d", i, c.reqs[i].URL.Path, len(text))
		}
	}
	if c.reqs[2].URL.Path != "/bot123:abc/sendMessage" || c.reqs[3].Header.Get("X-Gotify-Key") != "gt" {
		t.Errorf("telegram path %s, gotify key %q", c.reqs[2].URL.Path, c.reqs[3].Header.Get("X-Gotify-Key"))
	}
}

type fake struct {
	name string
	mu   sync.Mutex
	sent []Message
}

func (f *fake) Name() string {
	if f.name == "" {
		return "fake"
	}
	return f.name
}
func (f *fake) Send(_ context.Context, m Message) error {
	f.mu.Lock()
	f.sent = append(f.sent, m)
	f.mu.Unlock()
	return nil
}

func TestDispatcherFiltersAndCooldown(t *testing.T) {
	f := &fake{}
	d := NewDispatcher([]Route{{Notifier: f, MinSeverity: event.Medium}}, time.Hour, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	e := sample()
	if !d.Submit(e) {
		t.Fatal("first event suppressed")
	}
	if d.Submit(e) {
		t.Error("duplicate within cooldown was not suppressed")
	}
	login := &event.Event{Kind: event.SSHLogin, Severity: event.Medium, Source: "1.2.3.4", Title: "login"}
	d.Submit(login)
	d.Submit(login)
	d.Submit(&event.Event{Kind: event.SSHProbe, Severity: event.Low, Source: "5.6.7.8", Title: "probe"})
	cancel()
	<-done
	if len(f.sent) != 3 {
		t.Fatalf("sent %d messages, want 3 (scan + 2 logins, low-severity probe filtered)", len(f.sent))
	}
}

func TestBuildErrors(t *testing.T) {
	for _, c := range []TargetConfig{{}, {Type: "telegram", Token: "x"}, {Type: "nope"}, {Topic: "t", MinSeverity: "loud"}} {
		if _, err := Build(c, event.Info, false); err == nil {
			t.Errorf("expected error for %+v", c)
		}
	}
}

func TestEndpoint(t *testing.T) {
	for _, tc := range []struct {
		c    TargetConfig
		want string
		ok   bool
	}{
		{TargetConfig{Topic: "x"}, "https://ntfy.sh", true},
		{TargetConfig{Type: "ntfy", URL: "https://ntfy.example.com"}, "https://ntfy.example.com", true},
		{TargetConfig{Type: "smtp", SMTPHost: "mail.example.com"}, "smtp://mail.example.com:587", true},
		{TargetConfig{Type: "email", SMTPHost: "mail.example.com", SMTPPort: 465}, "smtp://mail.example.com:465", true},
		{TargetConfig{Type: "pagerduty"}, "https://events.pagerduty.com", true},
		{TargetConfig{Type: "slack", URL: "https://hooks.slack.com/services/x"}, "https://hooks.slack.com/services/x", true},
		{TargetConfig{Type: "exec", Command: []string{"x"}}, "", false},
	} {
		if got, ok := Endpoint(tc.c); got != tc.want || ok != tc.ok {
			t.Errorf("%+v: got %q %v", tc.c, got, ok)
		}
	}
}

func TestVerdictBypassesCooldown(t *testing.T) {
	f := &fake{}
	d := NewDispatcher([]Route{{Notifier: f, MinSeverity: event.Low}}, 10*time.Minute, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	verdict := &event.Event{Kind: event.ScanVerdict, Severity: event.Medium, Source: "198.51.100.23", Title: "Verdict"}
	for i := range 2 {
		if !d.Submit(verdict) {
			t.Errorf("scan_verdict %d was suppressed by the cooldown", i+1)
		}
	}
	ret := &event.Event{Kind: event.ScanReturn, Severity: event.High, Source: "198.51.100.23", Title: "Scanner came back"}
	if !d.Submit(ret) {
		t.Error("first scan_return suppressed")
	}
	if d.Submit(ret) {
		t.Error("second scan_return within cooldown was not suppressed")
	}
	cancel()
	<-done
	if len(f.sent) != 3 {
		t.Fatalf("sent %d, want 3", len(f.sent))
	}
}

func TestScannerEventsShareIncident(t *testing.T) {
	key := func(k event.Kind) string {
		return incidentKey(Message{Event: &event.Event{Kind: k, Host: "web1", Source: "198.51.100.23"}})
	}
	want := key(event.ScanReport)
	for _, k := range []event.Kind{event.ScanAlert, event.ScanReturn, event.ScanVerdict} {
		if got := key(k); got != want {
			t.Errorf("%s incident key = %q, want %q", k, got, want)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestBuildCompact(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  *bool
		def  bool
		want bool
	}{
		{"default on", nil, true, true},
		{"default off", nil, false, false},
		{"target off", ptr(false), true, false},
		{"target on", ptr(true), false, true},
	} {
		r, err := Build(TargetConfig{Topic: "t", Compact: tc.set}, event.Info, tc.def)
		if err != nil {
			t.Fatal(err)
		}
		if r.Compact != tc.want {
			t.Errorf("%s: Compact = %v, want %v", tc.name, r.Compact, tc.want)
		}
	}
}

func TestDispatcherCompactPerRoute(t *testing.T) {
	short, full := &fake{name: "short"}, &fake{name: "full"}
	d := NewDispatcher([]Route{{Notifier: short, Compact: true}, {Notifier: full}}, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	got := d.SendNow(context.Background(), sample())
	if _, ok := got["short"]; !ok || len(got) != 2 {
		t.Fatalf("SendNow = %v", got)
	}
	if len(short.sent) != 1 || len(full.sent) != 1 {
		t.Fatalf("sent short=%d full=%d", len(short.sent), len(full.sent))
	}
	if m := short.sent[0]; m.Body != "banned via fail2ban jail netmore" || m.Details != "" {
		t.Errorf("compact route got %+v", m)
	}
	if m := full.sent[0]; !strings.Contains(m.Body, "Tool: nmap") || m.Details == "" {
		t.Errorf("full route got %+v", m)
	}
}

func TestWebhookCompactKeepsEvent(t *testing.T) {
	var c capture
	srv := c.server(t)
	r, err := Build(TargetConfig{Type: "webhook", URL: srv.URL}, event.Info, true)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher([]Route{r}, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.SendNow(context.Background(), sample())
	var got map[string]any
	if err := json.Unmarshal([]byte(c.body[0]), &got); err != nil {
		t.Fatal(err)
	}
	if got["message"] != "banned via fail2ban jail netmore" {
		t.Errorf("message = %v", got["message"])
	}
	if _, ok := got["details"]; ok {
		t.Errorf("details present: %v", got)
	}
	if ev, _ := got["event"].(map[string]any); ev["source"] != "198.51.100.23" {
		t.Errorf("event = %v", got["event"])
	}
}

func TestDeliverCompactPerRoute(t *testing.T) {
	short, full := &fake{}, &fake{}
	d := NewDispatcher([]Route{{Notifier: short, Compact: true}, {Notifier: full}}, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.deliver(context.Background(), sample())
	if len(short.sent) != 1 || len(full.sent) != 1 {
		t.Fatalf("sent short=%d full=%d", len(short.sent), len(full.sent))
	}
	if m := short.sent[0]; m.Body != "banned via fail2ban jail netmore" || m.Details != "" {
		t.Errorf("compact route got %+v", m)
	}
	if m := full.sent[0]; !strings.Contains(m.Body, "Tool: nmap") || m.Details == "" {
		t.Errorf("full route got %+v", m)
	}
}

func progressEvent(kind event.Kind, sev event.Severity, source, id string) *event.Event {
	return &event.Event{Kind: kind, Severity: sev, Source: source, Title: "scan", Scan: &scan.Report{ID: id}}
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestReportAfterAlertIsQuiet(t *testing.T) {
	a, b := &fake{}, &fake{}
	d := NewDispatcher([]Route{{Notifier: a, MinSeverity: event.Medium}, {Notifier: b, MinSeverity: event.High}}, 0, quietLog())
	ctx := context.Background()
	d.deliver(ctx, progressEvent(event.ScanAlert, event.Medium, "198.51.100.23", "s1"))
	d.deliver(ctx, progressEvent(event.ScanReport, event.High, "198.51.100.23", "s1"))
	d.deliver(ctx, progressEvent(event.ScanReport, event.High, "198.51.100.24", "s2"))
	if len(a.sent) != 3 || len(b.sent) != 2 {
		t.Fatalf("sent a=%d b=%d, want 3 and 2", len(a.sent), len(b.sent))
	}
	if a.sent[0].Quiet {
		t.Error("the alert itself was quiet")
	}
	if !a.sent[1].Quiet {
		t.Error("report after a delivered alert was not quiet")
	}
	if a.sent[2].Quiet {
		t.Error("report of another scan was quiet")
	}
	if b.sent[0].Quiet || b.sent[1].Quiet {
		t.Error("route that filtered the alert got a quiet report")
	}
}

func TestQuietIsConsumedByTheReport(t *testing.T) {
	f := &fake{}
	d := NewDispatcher([]Route{{Notifier: f}}, 0, quietLog())
	ctx := context.Background()
	d.deliver(ctx, progressEvent(event.ScanAlert, event.Medium, "198.51.100.23", "s1"))
	d.deliver(ctx, progressEvent(event.ScanReport, event.Medium, "198.51.100.23", "s1"))
	d.deliver(ctx, progressEvent(event.ScanReport, event.Medium, "198.51.100.23", "s1"))
	if !f.sent[1].Quiet || f.sent[2].Quiet {
		t.Errorf("quiet flags %v %v, want true false", f.sent[1].Quiet, f.sent[2].Quiet)
	}
	if len(d.alerted) != 0 {
		t.Errorf("alerted holds %d entries after the report", len(d.alerted))
	}
}

type failAlerts struct{ fake }

func (f *failAlerts) Send(ctx context.Context, m Message) error {
	if m.Kind == event.ScanAlert {
		return errors.New("down")
	}
	return f.fake.Send(ctx, m)
}

func TestFailedAlertLeavesReportLoud(t *testing.T) {
	prev := retryWaits
	retryWaits = []time.Duration{0}
	t.Cleanup(func() { retryWaits = prev })
	f := &failAlerts{}
	d := NewDispatcher([]Route{{Notifier: f}}, 0, quietLog())
	ctx := context.Background()
	d.deliver(ctx, progressEvent(event.ScanAlert, event.Medium, "198.51.100.23", "s1"))
	d.deliver(ctx, progressEvent(event.ScanReport, event.Medium, "198.51.100.23", "s1"))
	if len(f.sent) != 1 || f.sent[0].Quiet {
		t.Errorf("sent %+v, want one loud report", f.sent)
	}
}

func TestAlertedHasHardCap(t *testing.T) {
	d := NewDispatcher([]Route{{Notifier: &fake{}}}, 0, quietLog())
	for i := range 10000 {
		d.alerted[strconv.Itoa(i)] = time.Now()
	}
	d.deliver(context.Background(), progressEvent(event.ScanAlert, event.Medium, "198.51.100.23", "s1"))
	if len(d.alerted) != 10000 {
		t.Errorf("alerted has %d entries, want 10000", len(d.alerted))
	}
	if _, ok := d.alerted["0|s1"]; ok {
		t.Error("new key stored past the cap")
	}
}

func TestAlertedIsBounded(t *testing.T) {
	d := NewDispatcher([]Route{{Notifier: &fake{}}}, 0, quietLog())
	old := time.Now().Add(-3 * time.Hour)
	for i := range 10001 {
		d.alerted[strconv.Itoa(i)] = old
	}
	d.deliver(context.Background(), progressEvent(event.ScanAlert, event.Medium, "198.51.100.23", "s1"))
	if len(d.alerted) != 1 {
		t.Errorf("alerted has %d entries, want 1", len(d.alerted))
	}
}

// stuck holds every notification but logins and critical events until
// release is closed.
type stuck struct {
	fake
	release chan struct{}
}

func (s *stuck) Send(ctx context.Context, m Message) error {
	if !Urgent(m.Event) {
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.fake.Send(ctx, m)
}

// Forged scanners each get their own cooldown, so a flood of them can fill
// the queue and keep delivery busy. A login or critical event still goes out
// at once.
func TestFloodDoesNotHoldUpUrgentEvents(t *testing.T) {
	s := &stuck{release: make(chan struct{})}
	d := NewDispatcher([]Route{{Notifier: s, MinSeverity: event.Low}}, time.Hour, quietLog())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	for i := range 400 {
		d.Submit(progressEvent(event.ScanReport, event.High, "src-"+strconv.Itoa(i), strconv.Itoa(i)))
	}
	login := &event.Event{Kind: event.SSHLogin, Severity: event.Critical, Source: "198.51.100.7", Title: "login"}
	if !d.Submit(login) {
		t.Fatal("login dropped behind the flood")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		n := len(s.sent)
		s.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("login not delivered while the queue was busy (%d sent)", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(s.release)
	cancel()
	<-done
	if s.sent[0].Event != login {
		t.Errorf("first delivery %q", s.sent[0].Title)
	}
}

func TestCooldownKeysAreBounded(t *testing.T) {
	d := NewDispatcher([]Route{{Notifier: &fake{}, MinSeverity: event.Low}}, time.Hour, quietLog())
	for i := range maxCooldownKeys + 500 {
		d.Submit(&event.Event{Kind: event.ScanAlert, Severity: event.Medium, Source: "src-" + strconv.Itoa(i)})
	}
	if n := len(d.last); n > maxCooldownKeys {
		t.Fatalf("%d cooldown keys", n)
	}
}
