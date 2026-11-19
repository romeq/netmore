package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"netmore/internal/event"
)

type Message struct {
	Title    string
	Body     string
	Details  string
	Severity event.Severity
	Kind     event.Kind
	Event    *event.Event
}

type Notifier interface {
	Name() string
	Send(ctx context.Context, m Message) error
}

type TargetConfig struct {
	Type        string            `yaml:"type"`
	Name        string            `yaml:"name"`
	MinSeverity string            `yaml:"min_severity"`
	Kinds       []string          `yaml:"kinds"`
	URL         string            `yaml:"url"`
	Topic       string            `yaml:"topic"`
	Token       string            `yaml:"token"`
	Username    string            `yaml:"username"`
	Password    string            `yaml:"password"`
	Markdown    *bool             `yaml:"markdown"`
	Click       string            `yaml:"click"`
	Headers     map[string]string `yaml:"headers"`
	ChatID      string            `yaml:"chat_id"`
	SMTPHost    string            `yaml:"smtp_host"`
	SMTPPort    int               `yaml:"smtp_port"`
	From        string            `yaml:"from"`
	To          []string          `yaml:"to"`
	StartTLS    *bool             `yaml:"starttls"`
}

type Route struct {
	Notifier    Notifier
	MinSeverity event.Severity
	Kinds       map[event.Kind]bool
}

func (r Route) accepts(e *event.Event) bool {
	if e.Kind == event.Test {
		return true
	}
	if e.Severity < r.MinSeverity {
		return false
	}
	return len(r.Kinds) == 0 || r.Kinds[e.Kind]
}

var httpClient = &http.Client{Timeout: 15 * time.Second}

// Build creates a notifier from its config. defaultMin applies when the
// target does not set min_severity.
func Build(c TargetConfig, defaultMin event.Severity) (Route, error) {
	typ := strings.ToLower(c.Type)
	if typ == "" {
		typ = "ntfy"
	}
	name := c.Name
	if name == "" {
		name = typ
	}
	md := func(def bool) bool {
		if c.Markdown == nil {
			return def
		}
		return *c.Markdown
	}
	var n Notifier
	switch typ {
	case "ntfy":
		if c.Topic == "" {
			return Route{}, errors.New("ntfy: topic is required")
		}
		url := c.URL
		if url == "" {
			url = "https://ntfy.sh"
		}
		n = &Ntfy{name: name, URL: url, Topic: c.Topic, Token: c.Token, User: c.Username, Pass: c.Password, Markdown: md(true), Click: c.Click, client: httpClient}
	case "webhook":
		if c.URL == "" {
			return Route{}, errors.New("webhook: url is required")
		}
		n = &Webhook{name: name, URL: c.URL, Headers: c.Headers, client: httpClient}
	case "slack":
		if c.URL == "" {
			return Route{}, errors.New("slack: url (incoming webhook) is required")
		}
		n = &Slack{name: name, URL: c.URL, client: httpClient}
	case "discord":
		if c.URL == "" {
			return Route{}, errors.New("discord: url (webhook) is required")
		}
		n = &Discord{name: name, URL: c.URL, client: httpClient}
	case "telegram":
		if c.Token == "" || c.ChatID == "" {
			return Route{}, errors.New("telegram: token and chat_id are required")
		}
		api := c.URL
		if api == "" {
			api = "https://api.telegram.org"
		}
		n = &Telegram{name: name, API: api, Token: c.Token, ChatID: c.ChatID, client: httpClient}
	case "gotify":
		if c.URL == "" || c.Token == "" {
			return Route{}, errors.New("gotify: url and token are required")
		}
		n = &Gotify{name: name, URL: c.URL, Token: c.Token, Markdown: md(true), client: httpClient}
	case "email", "smtp":
		if c.SMTPHost == "" || c.From == "" || len(c.To) == 0 {
			return Route{}, errors.New("email: smtp_host, from and to are required")
		}
		port := c.SMTPPort
		if port == 0 {
			port = 587
		}
		starttls := true
		if c.StartTLS != nil {
			starttls = *c.StartTLS
		}
		n = &Email{name: name, Host: c.SMTPHost, Port: port, User: c.Username, Pass: c.Password, From: c.From, To: c.To, StartTLS: starttls}
	default:
		return Route{}, fmt.Errorf("unknown notifier type %q", c.Type)
	}
	r := Route{Notifier: n, MinSeverity: defaultMin}
	if c.MinSeverity != "" {
		s, err := event.ParseSeverity(c.MinSeverity)
		if err != nil {
			return Route{}, fmt.Errorf("%s: %w", name, err)
		}
		r.MinSeverity = s
	}
	if len(c.Kinds) > 0 {
		r.Kinds = map[event.Kind]bool{}
		for _, k := range c.Kinds {
			r.Kinds[event.Kind(k)] = true
		}
	}
	return r, nil
}

// Dispatcher fans events out to routes asynchronously, with retries and a
// per-(kind, source) cooldown so a noisy source cannot flood a phone.
type Dispatcher struct {
	routes   []Route
	cooldown time.Duration
	log      *slog.Logger
	queue    chan *event.Event
	mu       sync.Mutex
	last     map[string]time.Time
	wg       sync.WaitGroup
}

func NewDispatcher(routes []Route, cooldown time.Duration, log *slog.Logger) *Dispatcher {
	return &Dispatcher{routes: routes, cooldown: cooldown, log: log, queue: make(chan *event.Event, 256), last: map[string]time.Time{}}
}

func (d *Dispatcher) Routes() []Route { return d.routes }

// Submit queues e for delivery. It reports false when the event was
// suppressed by the cooldown or the queue is full.
func (d *Dispatcher) Submit(e *event.Event) bool {
	if len(d.routes) == 0 {
		return false
	}
	if d.cooldown > 0 && e.Kind != event.SSHLogin && e.Source != "" {
		key := string(e.Kind) + "|" + e.Source
		d.mu.Lock()
		if t, ok := d.last[key]; ok && time.Since(t) < d.cooldown {
			d.mu.Unlock()
			return false
		}
		d.last[key] = time.Now()
		if len(d.last) > 10000 {
			for k, t := range d.last {
				if time.Since(t) > d.cooldown {
					delete(d.last, k)
				}
			}
		}
		d.mu.Unlock()
	}
	select {
	case d.queue <- e:
		return true
	default:
		d.log.Warn("notification queue full, dropping", "kind", e.Kind, "source", e.Source)
		return false
	}
}

func (d *Dispatcher) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			d.drain()
			return
		case e := <-d.queue:
			d.deliver(ctx, e)
		}
	}
}

func (d *Dispatcher) drain() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		select {
		case e := <-d.queue:
			d.deliver(ctx, e)
		default:
			return
		}
	}
}

func (d *Dispatcher) deliver(ctx context.Context, e *event.Event) {
	m := MessageOf(e)
	for _, r := range d.routes {
		if !r.accepts(e) {
			continue
		}
		var err error
		for attempt, wait := range []time.Duration{0, 2 * time.Second, 10 * time.Second} {
			if wait > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
			sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			err = r.Notifier.Send(sctx, m)
			cancel()
			if err == nil {
				break
			}
			d.log.Debug("notification attempt failed", "notifier", r.Notifier.Name(), "attempt", attempt+1, "err", err)
		}
		if err != nil {
			d.log.Error("notification failed", "notifier", r.Notifier.Name(), "kind", e.Kind, "err", err)
		}
	}
}

// SendNow delivers e synchronously to every route and returns per-route
// errors; used by `netmore test-notify`.
func (d *Dispatcher) SendNow(ctx context.Context, e *event.Event) map[string]error {
	out := map[string]error{}
	m := MessageOf(e)
	for _, r := range d.routes {
		if r.accepts(e) {
			out[r.Notifier.Name()] = r.Notifier.Send(ctx, m)
		}
	}
	return out
}

func MessageOf(e *event.Event) Message {
	body := e.Summary
	if len(e.Actions) > 0 {
		body += "\nActions: " + strings.Join(e.Actions, "; ")
	}
	return Message{
		Title:    fmt.Sprintf("[%s] %s", strings.ToUpper(e.Severity.String()), e.Title),
		Body:     body,
		Details:  e.Details,
		Severity: e.Severity,
		Kind:     e.Kind,
		Event:    e,
	}
}

// Truncate shortens s to at most n bytes without splitting a UTF-8 rune.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const mark = "\n…(truncated)"
	cut := max(n-len(mark), 0)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + mark
}

// compose joins body and a preformatted block within limit bytes, keeping
// the code fence closed when the block is cut.
func compose(body, details string, limit int, fence string) string {
	if details == "" {
		return Truncate(body, limit)
	}
	open, closing := "\n\n", ""
	if fence != "" {
		open, closing = "\n\n"+fence+"\n", "\n"+fence
	}
	room := limit - len(body) - len(open) - len(closing)
	if room < 200 {
		return Truncate(body, limit)
	}
	return body + open + Truncate(details, room) + closing
}
