// Package crowdsec sends NetMore's bans to a CrowdSec Local API (LAPI) as a
// registered machine, so CrowdSec's bouncers enforce them on this host and,
// with a shared LAPI or the console, everywhere else.
package crowdsec

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/romeq/netmore/internal/ban"
)

type Config struct {
	Enabled bool `yaml:"enabled"`
	// URL of the LAPI; default the credentials file's url, else
	// http://127.0.0.1:8080.
	URL string `yaml:"url"`
	// Credentials is a file written by
	// `cscli machines add netmore --auto -f FILE` (keys url, login,
	// password). Login, Password and URL override it.
	Credentials        string `yaml:"credentials"`
	Login              string `yaml:"login"`
	Password           string `yaml:"password"`
	CAFile             string `yaml:"ca_file"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
	// Share lets CrowdSec forward NetMore's alerts to CrowdSec Central
	// according to the console's share_custom setting. Off, decisions are
	// sent as manual (cscli) decisions, which the console shares only with
	// share_manual_decisions.
	Share bool `yaml:"share"`
	// Whitelists is the directory of CrowdSec parser whitelists whose ip and
	// cidr entries NetMore never bans (CrowdSec applies them to logs only,
	// not to decisions posted to the API). Default
	// /etc/crowdsec/parsers/s02-enrich; "-" disables.
	Whitelists string `yaml:"whitelists"`
}

// Scenarios NetMore reports; listed at login like an agent's scenarios.
var Scenarios = []string{"netmore/scan_alert", "netmore/scan_report", "netmore/ssh_bruteforce", "netmore/ssh_probe"}

type Client struct {
	base     string
	login    string
	password string
	version  string
	http     *http.Client

	origin     string
	whitelists string

	mu     sync.Mutex
	token  string
	expire time.Time

	wlMu   sync.Mutex
	wl     []whitelisted
	wlRead time.Time
}

type whitelisted struct {
	prefix netip.Prefix
	file   string
}

type credentials struct {
	URL        string `yaml:"url"`
	Login      string `yaml:"login"`
	Password   string `yaml:"password"`
	CACertPath string `yaml:"ca_cert_path"`
}

// New builds a client; it does not contact the LAPI.
func New(cfg Config, version string) (*Client, error) {
	var cred credentials
	if cfg.Credentials != "" {
		b, err := os.ReadFile(cfg.Credentials)
		if err != nil {
			return nil, fmt.Errorf("crowdsec credentials: %w", err)
		}
		if err := yaml.Unmarshal(b, &cred); err != nil {
			return nil, fmt.Errorf("crowdsec credentials %s: %w", cfg.Credentials, err)
		}
	}
	c := &Client{base: firstOf(cfg.URL, cred.URL, "http://127.0.0.1:8080"), login: firstOf(cfg.Login, cred.Login),
		password: firstOf(cfg.Password, cred.Password), version: firstOf(version, "dev"), origin: "cscli",
		whitelists: firstOf(cfg.Whitelists, "/etc/crowdsec/parsers/s02-enrich")}
	if cfg.Share {
		c.origin = "crowdsec"
	}
	if c.login == "" || c.password == "" {
		return nil, errors.New("crowdsec: login and password (or a credentials file from `cscli machines add`) are required")
	}
	u, err := url.Parse(c.base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("crowdsec url %q: want http(s)://host:port", c.base)
	}
	// cscli writes the LAPI's listen address, often 0.0.0.0.
	if h := u.Hostname(); h == "0.0.0.0" || h == "::" {
		u.Host = net.JoinHostPort("127.0.0.1", firstOf(u.Port(), "8080"))
	}
	c.base = strings.TrimRight(u.String(), "/")
	tlsCfg := &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify} //nolint:gosec // opt-in for self-signed LAPIs
	if ca := firstOf(cfg.CAFile, cred.CACertPath); ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("crowdsec ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("crowdsec ca_file %s: no certificates", ca)
		}
		tlsCfg.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	// The LAPI never redirects; following one would resend the token and the
	// alert to wherever it points.
	c.http = &http.Client{Timeout: 15 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return c, nil
}

func firstOf(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func (c *Client) Name() string { return "CrowdSec" }
func (c *Client) Close()       { c.http.CloseIdleConnections() }

// Timed: the decisions NetMore adds carry the ban duration.
func (c *Client) Timed() bool { return true }

// URL is the LAPI base URL in use.
func (c *Client) URL() string { return c.base }

type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("crowdsec LAPI: HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("crowdsec LAPI: HTTP %d", e.Status)
}

func (c *Client) do(ctx context.Context, path, token string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "netmore/"+c.version)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ue := (*url.Error)(nil); errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("crowdsec LAPI %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &e)
		return &apiError{Status: resp.StatusCode, Message: e.Message}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Login authenticates as the machine and caches the token.
func (c *Client) Login(ctx context.Context) error {
	var resp struct {
		Token  string `json:"token"`
		Expire string `json:"expire"`
	}
	err := c.do(ctx, "/v1/watchers/login", "", map[string]any{"machine_id": c.login, "password": c.password, "scenarios": Scenarios}, &resp)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && (ae.Status == http.StatusForbidden || ae.Status == http.StatusUnauthorized) {
			return fmt.Errorf("crowdsec: machine %q rejected: %w (check `cscli machines list`; it must be validated)", c.login, err)
		}
		return err
	}
	if resp.Token == "" {
		return errors.New("crowdsec LAPI: login returned no token")
	}
	exp, err := time.Parse(time.RFC3339, resp.Expire)
	if err != nil {
		exp = time.Now().Add(30 * time.Minute)
	}
	c.mu.Lock()
	c.token, c.expire = resp.Token, exp
	c.mu.Unlock()
	return nil
}

func (c *Client) currentToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	tok, exp := c.token, c.expire
	c.mu.Unlock()
	if tok != "" && time.Until(exp) > time.Minute {
		return tok, nil
	}
	if err := c.Login(ctx); err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token, nil
}

type source struct {
	Scope string `json:"scope"`
	Value string `json:"value"`
	IP    string `json:"ip"`
}

type decision struct {
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
}

type alert struct {
	Scenario        string     `json:"scenario"`
	ScenarioHash    string     `json:"scenario_hash"`
	ScenarioVersion string     `json:"scenario_version"`
	Message         string     `json:"message"`
	EventsCount     int        `json:"events_count"`
	StartAt         string     `json:"start_at"`
	StopAt          string     `json:"stop_at"`
	Capacity        int        `json:"capacity"`
	Leakspeed       string     `json:"leakspeed"`
	Simulated       bool       `json:"simulated"`
	Events          []any      `json:"events"`
	Remediation     bool       `json:"remediation"`
	Source          source     `json:"source"`
	Decisions       []decision `json:"decisions"`
}

// whitelistedBy returns the whitelist file overlapping net, which may be a
// single address, re-reading the directory every 10 minutes.
func (c *Client) whitelistedBy(net netip.Prefix) (whitelisted, bool) {
	if c.whitelists == "-" {
		return whitelisted{}, false
	}
	c.wlMu.Lock()
	defer c.wlMu.Unlock()
	if time.Since(c.wlRead) > 10*time.Minute {
		c.wlRead = time.Now()
		c.wl = readWhitelists(c.whitelists)
	}
	for _, w := range c.wl {
		if w.prefix.Overlaps(net) {
			return w, true
		}
	}
	return whitelisted{}, false
}

func readWhitelists(dir string) []whitelisted {
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	var out []whitelisted
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var p struct {
			Whitelist struct {
				IP   []string `yaml:"ip"`
				CIDR []string `yaml:"cidr"`
			} `yaml:"whitelist"`
		}
		if yaml.Unmarshal(b, &p) != nil {
			continue
		}
		for _, s := range p.Whitelist.CIDR {
			if pf, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
				out = append(out, whitelisted{pf.Masked(), f})
			}
		}
		for _, s := range p.Whitelist.IP {
			if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
				out = append(out, whitelisted{netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), f})
			}
		}
	}
	return out
}

// Exempt reports whether a CrowdSec parser whitelist covers ip.
func (c *Client) Exempt(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	if w, ok := c.whitelistedBy(netip.PrefixFrom(ip, ip.BitLen())); ok {
		return fmt.Sprintf("CrowdSec whitelist %s (%s)", w.file, w.prefix), true
	}
	return "", false
}

// Ban posts an alert carrying a ban decision for r.IP and, unless a
// whitelist overlaps it, one for r.Net (scope Range). The LAPI stores the
// decisions as given; profiles do not change them.
func (c *Client) Ban(ctx context.Context, r ban.Request) error {
	if why, ok := c.Exempt(r.IP); ok {
		return fmt.Errorf("%w by %s", ban.ErrIgnored, why)
	}
	ip := r.IP.Unmap().String()
	scenario := "netmore/" + r.Kind
	now := time.Now().UTC().Format(time.RFC3339)
	d := r.Duration
	if d <= 0 {
		d = 24 * time.Hour
	}
	decisions := []decision{{Origin: c.origin, Type: "ban", Scope: "Ip", Value: ip, Duration: d.String(), Scenario: scenario}}
	var partial error
	if r.Net.IsValid() {
		if w, ok := c.whitelistedBy(r.Net); ok {
			partial = fmt.Errorf("%w: CrowdSec whitelist %s (%s) is in %s", ban.ErrAddressOnly, w.file, w.prefix, r.Net)
		} else {
			decisions = append(decisions, decision{Origin: c.origin, Type: "ban", Scope: "Range", Value: r.Net.String(), Duration: d.String(), Scenario: scenario})
		}
	}
	body := []alert{{
		Scenario: scenario, ScenarioVersion: c.version, Message: "netmore: " + strings.ReplaceAll(r.Reason, "\n", " "),
		EventsCount: 1, StartAt: now, StopAt: now, Leakspeed: "0", Events: []any{}, Remediation: true,
		Source:    source{Scope: "Ip", Value: ip, IP: ip},
		Decisions: decisions,
	}}
	for attempt := 0; ; attempt++ {
		tok, err := c.currentToken(ctx)
		if err != nil {
			return err
		}
		err = c.do(ctx, "/v1/alerts", tok, body, nil)
		var ae *apiError
		if attempt == 0 && errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
			c.mu.Lock()
			c.token = ""
			c.mu.Unlock()
			continue
		}
		if err != nil {
			return err
		}
		return partial
	}
}
