package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
)

// send performs one HTTP request and treats any non-2xx status as an error.
func send(ctx context.Context, c *http.Client, method, target string, body []byte, headers map[string]string) error {
	return request(ctx, c, method, target, body, headers, nil)
}

// request performs one HTTP request, decoding a JSON response into out when
// out is not nil. Errors name only the host: several services put secrets in
// the URL path.
func request(ctx context.Context, c *http.Client, method, target string, body []byte, headers map[string]string, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return fmt.Errorf("invalid url: %w", redactURLError(err))
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", req.URL.Host, redactURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: HTTP %d: %s", req.URL.Host, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
			return fmt.Errorf("%s: decoding response: %w", req.URL.Host, err)
		}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// redactURLError drops the URL that net/http wraps around transport errors.
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func post(ctx context.Context, c *http.Client, target string, body []byte, headers map[string]string) error {
	return send(ctx, c, http.MethodPost, target, body, headers)
}

func sendJSON(ctx context.Context, c *http.Client, method, target string, v any, headers map[string]string) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	h := map[string]string{"Content-Type": "application/json"}
	for k, v := range headers {
		h[k] = v
	}
	return send(ctx, c, method, target, b, h)
}

func postJSON(ctx context.Context, c *http.Client, target string, v any, headers map[string]string) error {
	return sendJSON(ctx, c, http.MethodPost, target, v, headers)
}

func postForm(ctx context.Context, c *http.Client, target string, form url.Values, headers map[string]string) error {
	h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for k, v := range headers {
		h[k] = v
	}
	return post(ctx, c, target, []byte(form.Encode()), h)
}

// endpoint joins a base URL and a path, tolerating a trailing slash on base.
func endpoint(base, path string) string {
	return strings.TrimRight(base, "/") + path
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// noMentions puts a word joiner after every @, so text the scanning or
// brute-forcing client chose ("@all", "@**everyone**", "@room") cannot
// notify a whole channel. It stays readable and copyable.
func noMentions(s string) string { return strings.ReplaceAll(s, "@", "@\u2060") }

// noMarkup puts a word joiner into "](", "][", "]:", after "<" and between
// backticks, so text the remote side chose cannot form a Markdown link or
// image ([text](url), [text][ref], [ref]: url) that hides where it leads, an
// autolink or HTML tag, or a code fence that swallows the rest. Use it for
// text a target renders as Markdown, outside code blocks.
var noMarkup = strings.NewReplacer("](", "]\u2060(", "][", "]\u2060[", "]:", "]\u2060:", "<", "<\u2060", "``", "`\u2060`").Replace

// listed turns the bullets of a rendered message into Markdown list items.
// Apply it after noMarkup.
func listed(s string) string {
	s = strings.ReplaceAll("\n"+s, "\n"+subBullet, "\n   * ")
	return strings.ReplaceAll(s, "\n"+bullet, "\n* ")[1:]
}

// codeSafe keeps text inside a ``` block from closing it.
var codeSafe = strings.NewReplacer("``", "`\u2060`").Replace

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

func ntfyPriorityOf(m Message) string {
	if m.Quiet {
		return "2"
	}
	return ntfyPriority(m.Severity)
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
	title, text := headline(m)
	if n.Markdown {
		text = listed(noMarkup(text))
	}
	body := compose(text, m.Details, 4000, fence)
	h := map[string]string{
		"Priority": ntfyPriorityOf(m),
		"Tags":     ntfyTags(m),
	}
	if title != "" {
		h["Title"] = ascii(title)
	}
	if n.Markdown {
		h["Markdown"] = "yes"
	}
	if n.Click != "" {
		h["Click"] = n.Click
	}
	switch {
	case n.Token != "":
		h["Authorization"] = "Bearer " + n.Token
	case n.User != "":
		h["Authorization"] = basicAuth(n.User, n.Pass)
	}
	return post(ctx, n.client, endpoint(n.URL, "/"+n.Topic), []byte(body), h)
}

func buildNtfy(c TargetConfig, name string) (Notifier, error) {
	if c.Topic == "" {
		return nil, errors.New("topic is required")
	}
	return &Ntfy{name: name, URL: orDefault(c.URL, "https://ntfy.sh"), Topic: c.Topic, Token: c.Token, User: c.Username, Pass: c.Password, Markdown: c.markdown(true), Click: c.Click, client: httpClient}, nil
}

type Webhook struct {
	name, URL string
	Headers   map[string]string
	client    *http.Client
}

func (w *Webhook) Name() string  { return w.name }
func (w *Webhook) keepsDetails() {}

// webhookPayload is the JSON document the webhook and command notifiers
// deliver: the rendered message plus the full event.
type webhookPayload struct {
	Title    string       `json:"title"`
	Message  string       `json:"message"`
	Details  string       `json:"details,omitempty"`
	Severity string       `json:"severity"`
	Kind     event.Kind   `json:"kind"`
	Event    *event.Event `json:"event"`
}

func payloadOf(m Message) webhookPayload {
	return webhookPayload{m.Title, m.Body, m.Details, m.Severity.String(), m.Kind, m.Event}
}

func (w *Webhook) Send(ctx context.Context, m Message) error {
	return postJSON(ctx, w.client, w.URL, payloadOf(m), w.Headers)
}

func buildWebhook(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" {
		return nil, errors.New("url is required")
	}
	return &Webhook{name: name, URL: c.URL, Headers: c.Headers, client: httpClient}, nil
}

type Slack struct {
	name, URL string
	client    *http.Client
}

func (s *Slack) Name() string { return s.name }

func (s *Slack) Send(ctx context.Context, m Message) error {
	text := compose("*"+slackEscape(m.Title)+"*\n"+slackEscape(m.Body), slackEscape(m.Details), 3800, "```")
	return postJSON(ctx, s.client, s.URL, map[string]string{"text": text}, nil)
}

// slackEscape keeps text such as a user name of "<!channel>" or
// "<https://…|unban>" from becoming a mention or a link, as Slack documents.
var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace

func buildSlack(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" {
		return nil, errors.New("url (incoming webhook) is required")
	}
	return &Slack{name: name, URL: c.URL, client: httpClient}, nil
}

type Discord struct {
	name, URL string
	client    *http.Client
}

func (d *Discord) Name() string { return d.name }

func (d *Discord) Send(ctx context.Context, m Message) error {
	text := compose("**"+noMarkup(m.Title)+"**\n"+listed(noMarkup(m.Body)), m.Details, 1990, "```")
	// Messages carry text the scanned or brute-forcing client chose (user
	// names, requests); "@everyone" in it must not ping the server.
	payload := map[string]any{"content": text, "allowed_mentions": map[string][]string{"parse": {}}}
	if m.Quiet {
		payload["flags"] = 4096 // SUPPRESS_NOTIFICATIONS
	}
	return postJSON(ctx, d.client, d.URL, payload, nil)
}

func buildDiscord(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" {
		return nil, errors.New("url (webhook) is required")
	}
	return &Discord{name: name, URL: c.URL, client: httpClient}, nil
}

type Telegram struct {
	name, API, Token, ChatID string
	client                   *http.Client
}

func (t *Telegram) Name() string { return t.name }

func (t *Telegram) Send(ctx context.Context, m Message) error {
	head := "<b>" + html.EscapeString(noMentions(m.Title)) + "</b>\n"
	head += escapeTo(noMentions(m.Body), 4000-len(head))
	text := head
	if m.Details != "" {
		room := 4000 - len(head) - len("\n\n<pre></pre>")
		if room > 200 {
			text += "\n\n<pre>" + html.EscapeString(Truncate(noMentions(m.Details), room*3/4)) + "</pre>"
		}
	}
	payload := map[string]any{
		"chat_id":                  t.ChatID,
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if m.Quiet {
		payload["disable_notification"] = true
	}
	return postJSON(ctx, t.client, endpoint(t.API, "/bot"+t.Token+"/sendMessage"), payload, nil)
}

// escapeTo HTML-escapes as much of s as fits in n bytes.
func escapeTo(s string, n int) string {
	for {
		esc := html.EscapeString(s)
		if len(esc) <= n || len(s) <= 32 {
			return esc
		}
		s = Truncate(s, min(len(s)*n/len(esc), len(s)-1))
	}
}

func buildTelegram(c TargetConfig, name string) (Notifier, error) {
	if c.Token == "" || c.ChatID == "" {
		return nil, errors.New("token and chat_id are required")
	}
	return &Telegram{name: name, API: orDefault(c.URL, "https://api.telegram.org"), Token: c.Token, ChatID: c.ChatID, client: httpClient}, nil
}

type Gotify struct {
	name, URL, Token string
	Markdown         bool
	client           *http.Client
}

func (g *Gotify) Name() string { return g.name }

func gotifyPriority(m Message) int {
	p := int(m.Severity) * 2
	if m.Quiet {
		return min(p, 2)
	}
	return p
}

func (g *Gotify) Send(ctx context.Context, m Message) error {
	fence := ""
	if g.Markdown {
		fence = "```"
	}
	title, text := headline(m)
	if g.Markdown {
		title, text = noMarkup(title), listed(noMarkup(text))
	}
	payload := map[string]any{
		"message":  compose(text, m.Details, 60000, fence),
		"priority": gotifyPriority(m),
	}
	if title != "" {
		payload["title"] = title
	}
	if g.Markdown {
		payload["extras"] = map[string]any{"client::display": map[string]string{"contentType": "text/markdown"}}
	}
	return postJSON(ctx, g.client, endpoint(g.URL, "/message"), payload, map[string]string{"X-Gotify-Key": g.Token})
}

func buildGotify(c TargetConfig, name string) (Notifier, error) {
	if c.URL == "" || c.Token == "" {
		return nil, errors.New("url and token are required")
	}
	return &Gotify{name: name, URL: c.URL, Token: c.Token, Markdown: c.markdown(true), client: httpClient}, nil
}

type Email struct {
	name, Host, User, Pass, From string
	Port                         int
	To                           []string
	StartTLS                     bool
	dial                         func(ctx context.Context, addr string) (net.Conn, error) // tests
}

func (e *Email) Name() string { return e.name }

func buildEmail(c TargetConfig, name string) (Notifier, error) {
	if c.SMTPHost == "" || c.From == "" || len(c.To) == 0 {
		return nil, errors.New("smtp_host, from and to are required")
	}
	port := c.SMTPPort
	if port == 0 {
		port = 587
	}
	starttls := true
	if c.StartTLS != nil {
		starttls = *c.StartTLS
	}
	return &Email{name: name, Host: c.SMTPHost, Port: port, User: c.Username, Pass: c.Password, From: c.From, To: c.To, StartTLS: starttls}, nil
}

// loopback reports whether host is this machine, where a relay without TLS
// has no network path to protect.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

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
	switch {
	case e.Port == 465:
		conn, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{ServerName: e.Host})
	case e.dial != nil:
		conn, err = e.dial(ctx, addr)
	default:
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
		ok, _ := c.Extension("STARTTLS")
		switch {
		case ok:
			if err := c.StartTLS(&tls.Config{ServerName: e.Host}); err != nil {
				return err
			}
		case !loopback(e.Host):
			// Anyone on the path can strip STARTTLS from the greeting.
			return fmt.Errorf("%s does not offer STARTTLS; set starttls: false to send without encryption", e.Host)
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
