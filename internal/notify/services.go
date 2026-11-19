package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"netmore/internal/event"
)

func post(ctx context.Context, c *http.Client, url string, body []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: HTTP %d: %s", url, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

func postJSON(ctx context.Context, c *http.Client, url string, v any, headers map[string]string) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	h := map[string]string{"Content-Type": "application/json"}
	for k, v := range headers {
		h[k] = v
	}
	return post(ctx, c, url, b, h)
}

func ascii(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '—' || r == '–':
			b.WriteByte('-')
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

type Ntfy struct {
	name, URL, Topic, Token, User, Pass, Click string
	Markdown                                   bool
	client                                     *http.Client
}

func (n *Ntfy) Name() string { return n.name }

func ntfyPriority(s event.Severity) string {
	switch s {
	case event.Critical:
		return "5"
	case event.High:
		return "4"
	case event.Medium:
		return "3"
	}
	return "2"
}

func ntfyTags(m Message) string {
	tags := map[event.Severity]string{event.Critical: "rotating_light", event.High: "warning", event.Medium: "mag", event.Low: "information_source", event.Info: "information_source"}[m.Severity]
	switch {
	case strings.HasPrefix(string(m.Kind), "scan"):
		tags += ",radar"
	case strings.HasPrefix(string(m.Kind), "ssh"):
		tags += ",key"
	case m.Kind == event.Ban:
		tags += ",no_entry"
	}
	return tags
}

func (n *Ntfy) Send(ctx context.Context, m Message) error {
	fence := ""
	if n.Markdown {
		fence = "```"
	}
	body := compose(m.Body, m.Details, 4000, fence)
	h := map[string]string{
		"Title":    ascii(m.Title),
		"Priority": ntfyPriority(m.Severity),
		"Tags":     ntfyTags(m),
	}
	if n.Markdown {
		h["Markdown"] = "yes"
	}
	if n.Click != "" {
		h["Click"] = n.Click
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(n.URL, "/")+"/"+n.Topic, strings.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range h {
		req.Header.Set(k, v)
	}
	switch {
	case n.Token != "":
		req.Header.Set("Authorization", "Bearer "+n.Token)
	case n.User != "":
		req.SetBasicAuth(n.User, n.Pass)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("ntfy: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

type Webhook struct {
	name, URL string
	Headers   map[string]string
	client    *http.Client
}

func (w *Webhook) Name() string { return w.name }

func (w *Webhook) Send(ctx context.Context, m Message) error {
	payload := struct {
		Title    string       `json:"title"`
		Message  string       `json:"message"`
		Details  string       `json:"details,omitempty"`
		Severity string       `json:"severity"`
		Kind     event.Kind   `json:"kind"`
		Event    *event.Event `json:"event"`
	}{m.Title, m.Body, m.Details, m.Severity.String(), m.Kind, m.Event}
	return postJSON(ctx, w.client, w.URL, payload, w.Headers)
}

type Slack struct {
	name, URL string
	client    *http.Client
}

func (s *Slack) Name() string { return s.name }

func (s *Slack) Send(ctx context.Context, m Message) error {
	text := compose("*"+m.Title+"*\n"+m.Body, m.Details, 3800, "```")
	return postJSON(ctx, s.client, s.URL, map[string]string{"text": text}, nil)
}

type Discord struct {
	name, URL string
	client    *http.Client
}

func (d *Discord) Name() string { return d.name }

func (d *Discord) Send(ctx context.Context, m Message) error {
	text := compose("**"+m.Title+"**\n"+m.Body, m.Details, 1990, "```")
	return postJSON(ctx, d.client, d.URL, map[string]string{"content": text}, nil)
}

type Telegram struct {
	name, API, Token, ChatID string
	client                   *http.Client
}

func (t *Telegram) Name() string { return t.name }

func (t *Telegram) Send(ctx context.Context, m Message) error {
	head := "<b>" + html.EscapeString(m.Title) + "</b>\n" + html.EscapeString(m.Body)
	text := head
	if m.Details != "" {
		room := 4000 - len(head) - len("\n\n<pre></pre>")
		if room > 200 {
			text += "\n\n<pre>" + html.EscapeString(Truncate(m.Details, room*3/4)) + "</pre>"
		}
	}
	url := strings.TrimRight(t.API, "/") + "/bot" + t.Token + "/sendMessage"
	return postJSON(ctx, t.client, url, map[string]any{
		"chat_id":                  t.ChatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}, nil)
}

type Gotify struct {
	name, URL, Token string
	Markdown         bool
	client           *http.Client
}

func (g *Gotify) Name() string { return g.name }

func (g *Gotify) Send(ctx context.Context, m Message) error {
	fence := ""
	if g.Markdown {
		fence = "```"
	}
	payload := map[string]any{
		"title":    m.Title,
		"message":  compose(m.Body, m.Details, 60000, fence),
		"priority": int(m.Severity) * 2,
	}
	if g.Markdown {
		payload["extras"] = map[string]any{"client::display": map[string]string{"contentType": "text/markdown"}}
	}
	return postJSON(ctx, g.client, strings.TrimRight(g.URL, "/")+"/message", payload, map[string]string{"X-Gotify-Key": g.Token})
}

type Email struct {
	name, Host, User, Pass, From string
	Port                         int
	To                           []string
	StartTLS                     bool
}

func (e *Email) Name() string { return e.name }

func (e *Email) Send(ctx context.Context, m Message) error {
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
		e.From, strings.Join(e.To, ", "), ascii(m.Title), time.Now().Format(time.RFC1123Z))
	msg.WriteString(strings.ReplaceAll(m.Body, "\n", "\r\n"))
	if m.Details != "" {
		msg.WriteString("\r\n\r\n")
		msg.WriteString(strings.ReplaceAll(m.Details, "\n", "\r\n"))
	}
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	d := net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if e.Port == 465 {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{ServerName: e.Host})
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if e.Port != 465 && e.StartTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: e.Host}); err != nil {
				return err
			}
		}
	}
	if e.User != "" {
		if err := c.Auth(smtp.PlainAuth("", e.User, e.Pass, e.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(e.From); err != nil {
		return err
	}
	for _, to := range e.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg.Bytes()); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
