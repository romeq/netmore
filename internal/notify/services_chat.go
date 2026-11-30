package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/romeq/netmore/internal/event"
)

// Matrix posts an m.text message to a room through the client-server API.
// Room aliases (#room:server) are resolved to a room ID once.
type Matrix struct {
	name, URL, Token, Room string
	client                 *http.Client

	mu     sync.Mutex
	roomID string
}

func (x *Matrix) Name() string { return x.name }

func (x *Matrix) auth() map[string]string {
	return map[string]string{"Authorization": "Bearer " + x.Token}
}

func (x *Matrix) resolveRoom(ctx context.Context) (string, error) {
	if !strings.HasPrefix(x.Room, "#") {
		return x.Room, nil
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.roomID != "" {
		return x.roomID, nil
	}
	var out struct {
		RoomID string `json:"room_id"`
	}
	u := endpoint(x.URL, "/_matrix/client/v3/directory/room/"+url.PathEscape(x.Room))
	if err := request(ctx, x.client, http.MethodGet, u, nil, x.auth(), &out); err != nil {
		return "", fmt.Errorf("resolving room alias %s: %w", x.Room, err)
	}
	if out.RoomID == "" {
		return "", fmt.Errorf("room alias %s did not resolve", x.Room)
	}
	x.roomID = out.RoomID
	return x.roomID, nil
}

// txnID is stable across the dispatcher's retries of one event, so a retry
// after a lost response does not post the message twice.
func txnID(name string, m Message) string {
	if e := m.Event; e != nil && e.ID != "" {
		return fmt.Sprintf("netmore-%s-%s-%s", name, e.ID, strconv.FormatInt(e.Time.UnixNano(), 36))
	}
	return fmt.Sprintf("netmore-%s-%s", name, strconv.FormatInt(time.Now().UnixNano(), 36))
}

func (x *Matrix) Send(ctx context.Context, m Message) error {
	room, err := x.resolveRoom(ctx)
	if err != nil {
		return err
	}
	// An event may be 64 KiB; the details appear in both bodies.
	details := Truncate(noMentions(m.Details), 20000)
	m.Title, m.Body = noMentions(m.Title), noMentions(m.Body)
	plain := m.Title + "\n" + m.Body
	formatted := "<b>" + html.EscapeString(m.Title) + "</b><br>" + strings.ReplaceAll(html.EscapeString(m.Body), "\n", "<br>")
	if details != "" {
		plain += "\n\n" + details
		formatted += "<pre><code>" + html.EscapeString(details) + "</code></pre>"
	}
	u := endpoint(x.URL, "/_matrix/client/v3/rooms/"+url.PathEscape(room)+"/send/m.room.message/"+url.PathEscape(txnID(x.name, m)))
	msgtype := "m.text"
	if m.Quiet {
		msgtype = "m.notice"
	}
	return sendJSON(ctx, x.client, http.MethodPut, u, map[string]string{
		"msgtype":        msgtype,
		"body":           plain,
		"format":         "org.matrix.custom.html",
		"formatted_body": formatted,
	}, x.auth())
}

func buildMatrix(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" || c.Token == "" || c.Room == "" {
		return nil, errors.New("url (homeserver), token (access token) and room are required")
	}
	if !strings.HasPrefix(c.Room, "!") && !strings.HasPrefix(c.Room, "#") {
		return nil, fmt.Errorf("room %q: want a room ID (!id:server) or alias (#name:server)", c.Room)
	}
	return &Matrix{name: name, URL: c.URL, Token: c.Token, Room: c.Room, client: httpClient}, nil
}

// Teams posts an Adaptive Card to a Microsoft Teams Workflows (Power
// Automate) webhook.
type Teams struct {
	name, URL string
	client    *http.Client
}

func (t *Teams) Name() string { return t.name }

func teamsColor(s event.Severity) string {
	switch s {
	case event.Critical, event.High:
		return "Attention"
	case event.Medium:
		return "Warning"
	}
	return "Default"
}

// teamsLimit keeps the card under the 28 KB webhook limit; every detail line
// is its own TextBlock because Teams does not reliably honour single
// newlines inside one.
const (
	teamsDetailBytes = 10000
	teamsDetailLines = 120
)

func teamsDetails(details string) []any {
	lines := strings.Split(Truncate(details, teamsDetailBytes), "\n")
	if len(lines) > teamsDetailLines {
		lines = append(lines[:teamsDetailLines-1], "…(truncated)")
	}
	items := make([]any, 0, len(lines))
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			l = " "
		}
		items = append(items, map[string]any{"type": "TextBlock", "text": noMarkup(l), "fontType": "Monospace", "size": "Small", "spacing": "None"})
	}
	return items
}

func (t *Teams) Send(ctx context.Context, m Message) error {
	// TextBlocks render Markdown, the monospace detail lines too.
	body := []any{map[string]any{"type": "TextBlock", "text": noMarkup(m.Title), "weight": "Bolder", "size": "Medium", "wrap": true, "color": teamsColor(m.Severity)}}
	for _, line := range strings.Split(m.Body, "\n") {
		if strings.TrimSpace(line) != "" {
			body = append(body, map[string]any{"type": "TextBlock", "text": noMarkup(line), "wrap": true, "spacing": "Small"})
		}
	}
	if m.Details != "" {
		body = append(body, map[string]any{"type": "Container", "style": "emphasis", "spacing": "Medium", "items": teamsDetails(m.Details)})
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"msteams": map[string]string{"width": "Full"},
		"body":    body,
	}
	return postJSON(ctx, t.client, t.URL, map[string]any{
		"type":        "message",
		"attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}},
	}, nil)
}

func buildTeams(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" {
		return nil, errors.New("url (Workflows webhook) is required")
	}
	return &Teams{name: name, URL: c.URL, client: httpClient}, nil
}

// ChatWebhook posts {"text": …} to an incoming webhook, the format shared by
// Mattermost, Rocket.Chat and Google Chat. They differ in bold markup and
// message size.
type ChatWebhook struct {
	name, URL, Channel string
	Bold               string
	Limit              int
	Lists              bool                // "* " starts a list item
	Defang             func(string) string // neutralises mention syntax
	client             *http.Client
}

func (w *ChatWebhook) Name() string { return w.name }

func (w *ChatWebhook) Send(ctx context.Context, m Message) error {
	body := noMarkup(w.Defang(m.Body))
	if w.Lists {
		body = listed(body)
	}
	payload := map[string]string{"text": compose(w.Bold+noMarkup(w.Defang(m.Title))+w.Bold+"\n"+body, w.Defang(m.Details), w.Limit, "```")}
	if w.Channel != "" {
		payload["channel"] = w.Channel
	}
	return postJSON(ctx, w.client, w.URL, payload, nil)
}

func buildMattermost(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" {
		return nil, errors.New("url (incoming webhook) is required")
	}
	return &ChatWebhook{name: name, URL: c.URL, Channel: c.Channel, Bold: "**", Limit: 16000, Lists: true, Defang: noMentions, client: httpClient}, nil
}

func buildRocketChat(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" {
		return nil, errors.New("url (incoming webhook) is required")
	}
	return &ChatWebhook{name: name, URL: c.URL, Channel: c.Channel, Bold: "*", Limit: 4900, Lists: true, Defang: noMentions, client: httpClient}, nil
}

func buildGoogleChat(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" {
		return nil, errors.New("url (space webhook) is required")
	}
	// Google Chat mentions everyone with <users/all> and links with <url|text>.
	return &ChatWebhook{name: name, URL: c.URL, Bold: "*", Limit: 4000, Defang: strings.NewReplacer("<", "<\u2060").Replace, client: httpClient}, nil
}

// Zulip sends a channel (stream) message, or a direct message when only
// recipients are configured.
type Zulip struct {
	name, URL, Email, Key, Channel, Topic string
	To                                    []string
	client                                *http.Client
}

func (z *Zulip) Name() string { return z.name }

func (z *Zulip) Send(ctx context.Context, m Message) error {
	form := url.Values{}
	form.Set("content", compose("**"+noMarkup(noMentions(m.Title))+"**\n"+listed(noMarkup(noMentions(m.Body))), noMentions(m.Details), 10000, "```"))
	if z.Channel != "" {
		form.Set("type", "stream")
		form.Set("to", z.Channel)
		form.Set("topic", clip(z.Topic, 60))
	} else {
		to, _ := json.Marshal(z.To)
		form.Set("type", "private")
		form.Set("to", string(to))
	}
	return postForm(ctx, z.client, endpoint(z.URL, "/api/v1/messages"), form, map[string]string{"Authorization": basicAuth(z.Email, z.Key)})
}

func buildZulip(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" || c.Username == "" || c.Token == "" {
		return nil, errors.New("url, username (bot email) and token (API key) are required")
	}
	if c.Channel == "" && len(c.To) == 0 {
		return nil, errors.New("channel (stream) or to (user emails) is required")
	}
	return &Zulip{name: name, URL: c.URL, Email: c.Username, Key: c.Token, Channel: c.Channel, Topic: orDefault(c.Topic, "netmore"), To: c.To, client: httpClient}, nil
}
