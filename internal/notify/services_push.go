package notify

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/romeq/netmore/internal/event"
)

// Pushover sends to the Pushover API (https://pushover.net/api).
type Pushover struct {
	name, API, Token, User, Device string
	client                         *http.Client
}

func (p *Pushover) Name() string { return p.name }

func pushoverPriority(s event.Severity) string {
	switch s {
	case event.Critical:
		return "1"
	case event.High, event.Medium:
		return "0"
	}
	return "-1"
}

func (p *Pushover) Send(ctx context.Context, m Message) error {
	form := url.Values{}
	form.Set("token", p.Token)
	form.Set("user", p.User)
	title, text := headline(m)
	if title != "" {
		form.Set("title", clip(title, 250))
	}
	// Pushover allows 1024 characters; a byte limit is never more than that.
	form.Set("message", compose(text, m.Details, 1024, ""))
	prio := pushoverPriority(m.Severity)
	if m.Quiet {
		prio = "-1"
	}
	form.Set("priority", prio)
	if m.Details != "" {
		form.Set("monospace", "1")
	}
	if p.Device != "" {
		form.Set("device", p.Device)
	}
	if m.Event != nil && !m.Event.Time.IsZero() {
		form.Set("timestamp", strconv.FormatInt(m.Event.Time.Unix(), 10))
	}
	return postForm(ctx, p.client, endpoint(p.API, "/1/messages.json"), form, nil)
}

func buildPushover(c TargetConfig, name string) (Notifier, error) {
	if c.Token == "" || c.UserKey == "" {
		return nil, errors.New("token (application token) and user_key are required")
	}
	return &Pushover{name: name, API: orDefault(c.URL, "https://api.pushover.net"), Token: c.Token, User: c.UserKey, Device: c.Device, client: httpClient}, nil
}

// Pushbullet creates a note push (https://docs.pushbullet.com/#create-push).
type Pushbullet struct {
	name, API, Token, Device, Channel string
	client                            *http.Client
}

func (p *Pushbullet) Name() string { return p.name }

func (p *Pushbullet) Send(ctx context.Context, m Message) error {
	payload := map[string]string{
		"type":  "note",
		"title": m.Title,
		"body":  compose(m.Body, m.Details, 4000, ""),
	}
	if p.Device != "" {
		payload["device_iden"] = p.Device
	}
	if p.Channel != "" {
		payload["channel_tag"] = p.Channel
	}
	return postJSON(ctx, p.client, endpoint(p.API, "/v2/pushes"), payload, map[string]string{"Access-Token": p.Token})
}

func buildPushbullet(c TargetConfig, name string) (Notifier, error) {
	if c.Token == "" {
		return nil, errors.New("token (access token) is required")
	}
	return &Pushbullet{name: name, API: orDefault(c.URL, "https://api.pushbullet.com"), Token: c.Token, Device: c.Device, Channel: c.Channel, client: httpClient}, nil
}

// Signal sends through a signal-cli-rest-api server
// (https://github.com/bbernhard/signal-cli-rest-api).
type Signal struct {
	name, URL, From string
	To              []string
	client          *http.Client
}

func (s *Signal) Name() string { return s.name }

func (s *Signal) Send(ctx context.Context, m Message) error {
	return postJSON(ctx, s.client, endpoint(s.URL, "/v2/send"), map[string]any{
		"message":    compose(m.Title+"\n"+m.Body, m.Details, 2000, ""),
		"number":     s.From,
		"recipients": s.To,
	}, nil)
}

func buildSignal(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" || c.From == "" || len(c.To) == 0 {
		return nil, errors.New("url (signal-cli-rest-api), from (registered number) and to are required")
	}
	return &Signal{name: name, URL: c.URL, From: c.From, To: c.To, client: httpClient}, nil
}
