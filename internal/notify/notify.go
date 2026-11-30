package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/romeq/netmore/internal/event"
)

type Message struct {
	Title    string
	Body     string
	Details  string
	Severity event.Severity
	Kind     event.Kind
	Event    *event.Event
	// Quiet asks the notifier to deliver without alerting, where it can.
	Quiet bool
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
	Compact     *bool             `yaml:"compact"`
	Click       string            `yaml:"click"`
	Headers     map[string]string `yaml:"headers"`
	ChatID      string            `yaml:"chat_id"`
	SMTPHost    string            `yaml:"smtp_host"`
	SMTPPort    int               `yaml:"smtp_port"`
	From        string            `yaml:"from"`
	To          []string          `yaml:"to"`
	StartTLS    *bool             `yaml:"starttls"`
	UserKey     string            `yaml:"user_key"`    // pushover
	Device      string            `yaml:"device"`      // pushover, pushbullet
	Room        string            `yaml:"room"`        // matrix
	Channel     string            `yaml:"channel"`     // mattermost, rocketchat, zulip, pushbullet
	RoutingKey  string            `yaml:"routing_key"` // pagerduty
	Key         string            `yaml:"key"`         // apprise
	URLs        []string          `yaml:"urls"`        // apprise
	Tag         string            `yaml:"tag"`         // apprise
	Command     []string          `yaml:"command"`     // command
}

// markdown reports the target's markdown setting, or def when unset.
func (c TargetConfig) markdown(def bool) bool {
	if c.Markdown == nil {
		return def
	}
	return *c.Markdown
}

type Route struct {
	Notifier    Notifier
	MinSeverity event.Severity
	Kinds       map[event.Kind]bool
	Compact     bool
}

// incidentNotifier marks notifiers that fold a scan's alert and report into
// one incident, whose body is the first event's: they need the full alert.
type incidentNotifier interface{ foldsIncidents() }

// detailNotifier marks notifiers that also deliver Event.Details, the raw
// reconstruction or timeline; the message a person reads has its facts.
type detailNotifier interface{ keepsDetails() }

func (r Route) message(e *event.Event) Message {
	if r.Compact {
		return CompactMessageOf(e)
	}
	_, incident := r.Notifier.(incidentNotifier)
	m := messageOf(e, !incident)
	if _, ok := r.Notifier.(detailNotifier); !ok {
		m.Details = ""
	}
	return m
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

var httpClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: sameOrigin}

// sameOrigin follows a redirect only to the same host, or from http to https
// on it. To another host, net/http would forward every header but
// Authorization and Cookie (X-Gotify-Key, Access-Token, configured webhook
// headers), resend the body on 307/308 (Pushover's token, PagerDuty's
// routing key), and send the previous URL as Referer, which holds the
// Telegram bot token, the Slack or Discord webhook secret, or the ntfy topic.
func sameOrigin(req *http.Request, via []*http.Request) error {
	from, to := via[0].URL, req.URL
	upgrade := from.Scheme == "http" && to.Scheme == "https" && from.Hostname() == to.Hostname() &&
		(from.Port() == "" || from.Port() == "80") && (to.Port() == "" || to.Port() == "443")
	switch {
	case len(via) >= 5:
		return errors.New("too many redirects")
	case from.Scheme == "https" && to.Scheme != "https":
		return errors.New("redirect from https to " + to.Scheme + " refused")
	case to.Host != from.Host && !upgrade:
		return errors.New("redirect to another host refused: " + to.Hostname())
	}
	req.Header.Del("Referer")
	return nil
}

// builder validates a target's settings and creates its notifier.
type builder func(c TargetConfig, name string) (Notifier, error)

var builders = map[string]builder{
	"ntfy":       buildNtfy,
	"webhook":    buildWebhook,
	"slack":      buildSlack,
	"discord":    buildDiscord,
	"telegram":   buildTelegram,
	"gotify":     buildGotify,
	"email":      buildEmail,
	"pushover":   buildPushover,
	"pushbullet": buildPushbullet,
	"signal":     buildSignal,
	"matrix":     buildMatrix,
	"teams":      buildTeams,
	"mattermost": buildMattermost,
	"rocketchat": buildRocketChat,
	"googlechat": buildGoogleChat,
	"zulip":      buildZulip,
	"pagerduty":  buildPagerDuty,
	"opsgenie":   buildOpsgenie,
	"apprise":    buildApprise,
	"command":    buildCommand,
}

var aliases = map[string]string{
	"smtp":        "email",
	"msteams":     "teams",
	"rocket.chat": "rocketchat",
	"google_chat": "googlechat",
	"gchat":       "googlechat",
	"exec":        "command",
}

// Types lists the notifier types Build accepts, without aliases.
func Types() []string {
	return slices.Sorted(maps.Keys(builders))
}

// Build creates a notifier from its config. defaultMin applies when the
// target does not set min_severity, and defaultCompact when it does not set
// compact.
func Build(c TargetConfig, defaultMin event.Severity, defaultCompact bool) (Route, error) {
	typ := strings.ToLower(strings.TrimSpace(c.Type))
	if typ == "" {
		typ = "ntfy"
	}
	if a, ok := aliases[typ]; ok {
		typ = a
	}
	name := c.Name
	if name == "" {
		name = typ
	}
	build, ok := builders[typ]
	if !ok {
		return Route{}, fmt.Errorf("unknown notifier type %q (want one of %s)", c.Type, strings.Join(Types(), ", "))
	}
	n, err := build(c, name)
	if err != nil {
		return Route{}, fmt.Errorf("%s: %w", typ, err)
	}
	r := Route{Notifier: n, MinSeverity: defaultMin, Compact: defaultCompact}
	if c.Compact != nil {
		r.Compact = *c.Compact
	}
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
	// urgent holds logins and critical events. They have their own room and
	// their own delivery goroutine, so a flood from forged sources can fill
	// queue and keep it busy without delaying or dropping them.
	urgent chan *event.Event
	mu     sync.Mutex
	last   map[string]time.Time
	swept  time.Time
	// alerted records the routes that delivered a scan_alert, so its report
	// goes out quietly.
	alerted map[string]time.Time
}

// Urgent reports whether e is delivered ahead of other notifications.
func Urgent(e *event.Event) bool { return e.Kind == event.SSHLogin || e.Severity >= event.Critical }

const maxCooldownKeys = 10000

// retryWaits are the waits before each delivery attempt; tests shorten it.
var retryWaits = []time.Duration{0, 2 * time.Second, 10 * time.Second}

func NewDispatcher(routes []Route, cooldown time.Duration, log *slog.Logger) *Dispatcher {
	return &Dispatcher{routes: routes, cooldown: cooldown, log: log, queue: make(chan *event.Event, 256), urgent: make(chan *event.Event, 64),
		last: map[string]time.Time{}, alerted: map[string]time.Time{}}
}

func (d *Dispatcher) Routes() []Route { return d.routes }

// Submit queues e for delivery. It reports false when the event was
// suppressed by the cooldown or the queue is full.
func (d *Dispatcher) Submit(e *event.Event) bool {
	if len(d.routes) == 0 {
		return false
	}
	// Logins are exempt; verdicts are already paced by
	// followup.interval, which the cooldown would randomly cut into.
	if d.cooldown > 0 && e.Kind != event.SSHLogin && e.Kind != event.ScanVerdict && e.Source != "" {
		key := string(e.Kind) + "|" + e.Source
		now := time.Now()
		d.mu.Lock()
		t, seen := d.last[key]
		if seen && now.Sub(t) < d.cooldown {
			d.mu.Unlock()
			return false
		}
		if len(d.last) >= maxCooldownKeys && now.Sub(d.swept) >= time.Second {
			d.swept = now
			for k, t := range d.last {
				if now.Sub(t) >= d.cooldown {
					delete(d.last, k)
				}
			}
		}
		// Past the cap a new source is sent but not remembered: sources can
		// be forged, and the map must not grow with them.
		if seen || len(d.last) < maxCooldownKeys {
			d.last[key] = now
		}
		d.mu.Unlock()
	}
	q := d.queue
	if Urgent(e) {
		q = d.urgent
	}
	select {
	case q <- e:
		return true
	default:
		d.log.Warn("notification queue full, dropping", "kind", e.Kind, "source", e.Source)
		return false
	}
}

func (d *Dispatcher) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { d.run(ctx, d.urgent) })
	d.run(ctx, d.queue)
	wg.Wait()
}

func (d *Dispatcher) run(ctx context.Context, q chan *event.Event) {
	for {
		select {
		case <-ctx.Done():
			d.drain(q)
			return
		case e := <-q:
			d.deliver(ctx, e)
		}
	}
}

func (d *Dispatcher) drain(q chan *event.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		select {
		case e := <-q:
			d.deliver(ctx, e)
		default:
			return
		}
	}
}

func (d *Dispatcher) deliver(ctx context.Context, e *event.Event) {
	for i, r := range d.routes {
		if !r.accepts(e) {
			continue
		}
		m := r.message(e)
		key := ""
		if e.Scan != nil && e.Scan.ID != "" {
			key = strconv.Itoa(i) + "|" + e.Scan.ID
		}
		if key != "" && e.Kind == event.ScanReport {
			d.mu.Lock()
			_, m.Quiet = d.alerted[key]
			delete(d.alerted, key)
			d.mu.Unlock()
		}
		var err error
		for attempt, wait := range retryWaits {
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
		} else if key != "" && e.Kind == event.ScanAlert {
			d.markAlerted(key)
		}
	}
}

const maxAlerted = 10000

// markAlerted bounds the map, since sources can be spoofed and a scan whose
// report never comes would otherwise leave its key behind.
func (d *Dispatcher) markAlerted(key string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.alerted) >= maxAlerted {
		for k, t := range d.alerted {
			if time.Since(t) > 2*time.Hour {
				delete(d.alerted, k)
			}
		}
	}
	// Past the cap the report goes out loud rather than the map growing.
	if len(d.alerted) < maxAlerted {
		d.alerted[key] = time.Now()
	}
}

// SendNow delivers e synchronously to every route and returns per-route
// errors; used by `netmore test-notify`.
func (d *Dispatcher) SendNow(ctx context.Context, e *event.Event) map[string]error {
	out := map[string]error{}
	for _, r := range d.routes {
		if r.accepts(e) {
			out[r.Notifier.Name()] = r.Notifier.Send(ctx, r.message(e))
		}
	}
	return out
}

func MessageOf(e *event.Event) Message { return messageOf(e, true) }

func messageOf(e *event.Event, shortAlert bool) Message {
	m := Message{Title: title(e), Body: longBody(e), Details: e.Details, Severity: e.Severity, Kind: e.Kind, Event: e}
	if shortAlert && e.Kind == event.ScanAlert && renderable(e) {
		m.Body, m.Details = shortBody(e), ""
	}
	return m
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

// clip shortens a single-line string such as a title to at most n bytes,
// ending it with an ellipsis when it was cut.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const mark = "…"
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
	if fence != "" {
		details = codeSafe(details)
	}
	room := limit - len(body) - len(open) - len(closing)
	if room < 200 {
		return Truncate(body, limit)
	}
	return body + open + Truncate(details, room) + closing
}

// defaultURLs are the API endpoints of hosted services when url is unset.
var defaultURLs = map[string]string{
	"ntfy":       "https://ntfy.sh",
	"telegram":   "https://api.telegram.org",
	"pushover":   "https://api.pushover.net",
	"pushbullet": "https://api.pushbullet.com",
	"pagerduty":  "https://events.pagerduty.com",
	"opsgenie":   "https://api.opsgenie.com",
}

// Endpoint returns the URL a target delivers to ("smtp://host:port" for
// email); ok is false for the command notifier or an invalid target.
func Endpoint(c TargetConfig) (string, bool) {
	typ := strings.ToLower(strings.TrimSpace(c.Type))
	if typ == "" {
		typ = "ntfy"
	}
	if a, ok := aliases[typ]; ok {
		typ = a
	}
	switch typ {
	case "command":
		return "", false
	case "email":
		if c.SMTPHost == "" {
			return "", false
		}
		port := c.SMTPPort
		if port == 0 {
			port = 587
		}
		return fmt.Sprintf("smtp://%s", net.JoinHostPort(c.SMTPHost, strconv.Itoa(port))), true
	}
	if c.URL != "" {
		return c.URL, true
	}
	u, ok := defaultURLs[typ]
	return u, ok
}
