package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
)

// incidentKey groups notifications about the same thing so incident tools
// update one alert instead of opening several: a scan's early alert and its
// final report share a key per source address, and so do the return alert
// and verdicts about what that scanner did next.
func incidentKey(m Message) string {
	e := m.Event
	if e == nil {
		return "netmore/" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	kind := string(e.Kind)
	switch e.Kind {
	case event.ScanAlert, event.ScanReport, event.ScanReturn, event.ScanVerdict:
		kind = "scan"
	}
	if e.Source != "" && e.Kind != event.Test {
		return "netmore/" + e.Host + "/" + kind + "/" + e.Source
	}
	return "netmore/" + e.Host + "/" + kind + "/" + e.ID + "/" + strconv.FormatInt(e.Time.UnixNano(), 36)
}

// eventFields are the event attributes attached as structured details.
func eventFields(m Message) map[string]string {
	out := map[string]string{"kind": string(m.Kind), "severity": m.Severity.String()}
	if e := m.Event; e != nil {
		for k, v := range map[string]string{"event_id": e.ID, "host": e.Host, "source_address": e.Source, "origin": e.Origin.String()} {
			if v != "" {
				out[k] = v
			}
		}
	}
	return out
}

func eventHost(m Message) string {
	if m.Event != nil && m.Event.Host != "" {
		return m.Event.Host
	}
	return "netmore"
}

// PagerDuty triggers an alert through Events API v2.
type PagerDuty struct {
	name, URL, Key string
	client         *http.Client
}

func (p *PagerDuty) Name() string    { return p.name }
func (p *PagerDuty) foldsIncidents() {}
func (p *PagerDuty) keepsDetails()   {}

func pagerDutySeverity(s event.Severity) string {
	switch s {
	case event.Critical:
		return "critical"
	case event.High:
		return "error"
	case event.Medium:
		return "warning"
	}
	return "info"
}

func (p *PagerDuty) Send(ctx context.Context, m Message) error {
	details := map[string]any{"summary": m.Body}
	for k, v := range eventFields(m) {
		details[k] = v
	}
	if m.Details != "" {
		details["reconstruction"] = Truncate(m.Details, 16000)
	}
	payload := map[string]any{
		"summary":        clip(m.Title, 1024),
		"source":         eventHost(m),
		"severity":       pagerDutySeverity(m.Severity),
		"component":      "netmore",
		"class":          string(m.Kind),
		"custom_details": details,
	}
	if m.Event != nil && !m.Event.Time.IsZero() {
		payload["timestamp"] = m.Event.Time.UTC().Format(time.RFC3339)
	}
	return postJSON(ctx, p.client, endpoint(p.URL, "/v2/enqueue"), map[string]any{
		"routing_key":  p.Key,
		"event_action": "trigger",
		"dedup_key":    clip(incidentKey(m), 255),
		"client":       "NetMore",
		"payload":      payload,
	}, nil)
}

func buildPagerDuty(c TargetConfig, name string) (Notifier, error) {
	key := orDefault(c.RoutingKey, c.Token)
	if key == "" {
		return nil, errors.New("routing_key (Events API v2 integration key) is required")
	}
	return &PagerDuty{name: name, URL: orDefault(c.URL, "https://events.pagerduty.com"), Key: key, client: httpClient}, nil
}

// Opsgenie creates an alert through the Alert API.
type Opsgenie struct {
	name, URL, Key string
	client         *http.Client
}

func (o *Opsgenie) Name() string    { return o.name }
func (o *Opsgenie) foldsIncidents() {}
func (o *Opsgenie) keepsDetails()   {}

func opsgeniePriority(s event.Severity) string {
	switch s {
	case event.Critical:
		return "P1"
	case event.High:
		return "P2"
	case event.Medium:
		return "P3"
	case event.Low:
		return "P4"
	}
	return "P5"
}

func (o *Opsgenie) Send(ctx context.Context, m Message) error {
	return postJSON(ctx, o.client, endpoint(o.URL, "/v2/alerts"), map[string]any{
		"message":     clip(m.Title, 130),
		"alias":       clip(incidentKey(m), 512),
		"description": compose(m.Body, m.Details, 15000, ""),
		"priority":    opsgeniePriority(m.Severity),
		"source":      "NetMore",
		"entity":      eventHost(m),
		"tags":        []string{"netmore", string(m.Kind), m.Severity.String()},
		"details":     eventFields(m),
	}, map[string]string{"Authorization": "GenieKey " + o.Key})
}

func buildOpsgenie(c TargetConfig, name string) (Notifier, error) {
	if c.Token == "" {
		return nil, errors.New("token (API integration key) is required")
	}
	return &Opsgenie{name: name, URL: orDefault(c.URL, "https://api.opsgenie.com"), Key: c.Token, client: httpClient}, nil
}

// Apprise hands the message to an Apprise API server
// (https://github.com/caronc/apprise-api), which fans it out to any of the
// services Apprise supports. With key it uses the server's stored
// configuration; with urls it is stateless.
type Apprise struct {
	name, URL, Key, Tag string
	URLs                []string
	Markdown            bool
	client              *http.Client
}

func (a *Apprise) Name() string { return a.name }

func appriseType(s event.Severity) string {
	switch s {
	case event.Critical, event.High:
		return "failure"
	case event.Medium:
		return "warning"
	}
	return "info"
}

func (a *Apprise) Send(ctx context.Context, m Message) error {
	fence, format := "", "text"
	if a.Markdown {
		fence, format = "```", "markdown"
	}
	title, text := headline(m)
	if a.Markdown {
		title, text = noMarkup(title), listed(noMarkup(text))
	}
	payload := map[string]string{
		"body":   compose(text, m.Details, 60000, fence),
		"type":   appriseType(m.Severity),
		"format": format,
	}
	if title != "" {
		payload["title"] = title
	}
	if a.Tag != "" {
		payload["tag"] = a.Tag
	}
	target := endpoint(a.URL, "/notify/")
	if a.Key != "" {
		target += url.PathEscape(a.Key)
	} else {
		payload["urls"] = strings.Join(a.URLs, ",")
	}
	return postJSON(ctx, a.client, target, payload, nil)
}

func buildApprise(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" {
		return nil, errors.New("url (Apprise API server) is required")
	}
	if (c.Key == "") == (len(c.URLs) == 0) {
		return nil, errors.New("set exactly one of key (stored configuration) or urls (Apprise URLs)")
	}
	return &Apprise{name: name, URL: c.URL, Key: c.Key, Tag: c.Tag, URLs: c.URLs, Markdown: c.markdown(false), client: httpClient}, nil
}

// Command runs a program for every notification. It receives the webhook
// JSON document on stdin and the main fields as NETMORE_* environment
// variables. No shell is involved; use ["sh", "-c", "…"] for one.
type Command struct {
	name string
	Argv []string
}

func (x *Command) Name() string  { return x.name }
func (x *Command) keepsDetails() {}

// limitedBuffer keeps the first n bytes written to it and discards the rest
// without failing the writer.
type limitedBuffer struct {
	buf bytes.Buffer
	n   int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.n - l.buf.Len(); room > 0 {
		l.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (x *Command) Send(ctx context.Context, m Message) error {
	in, err := json.Marshal(payloadOf(m))
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, x.Argv[0], x.Argv[1:]...)
	cmd.Stdin = bytes.NewReader(in)
	env := map[string]string{
		"NETMORE_TITLE":    m.Title,
		"NETMORE_MESSAGE":  m.Body,
		"NETMORE_DETAILS":  Truncate(m.Details, 32<<10),
		"NETMORE_SEVERITY": m.Severity.String(),
		"NETMORE_KIND":     string(m.Kind),
	}
	if e := m.Event; e != nil {
		env["NETMORE_EVENT_ID"] = e.ID
		env["NETMORE_HOST"] = e.Host
		env["NETMORE_SOURCE"] = e.Source
	}
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+strings.ReplaceAll(v, "\x00", ""))
	}
	out := &limitedBuffer{n: 512}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(out.buf.String()); msg != "" {
			return fmt.Errorf("%s: %w: %s", x.Argv[0], err, msg)
		}
		return fmt.Errorf("%s: %w", x.Argv[0], err)
	}
	return nil
}

func buildCommand(c TargetConfig, name string) (Notifier, error) {
	if len(c.Command) == 0 || c.Command[0] == "" {
		return nil, errors.New("command (program and arguments) is required")
	}
	return &Command{name: name, Argv: c.Command}, nil
}
