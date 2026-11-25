package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/ban"
)

type lapi struct {
	logins     atomic.Int32
	alerts     atomic.Int32
	reject     atomic.Int32 // alert POSTs to answer with 401
	lastLogin  map[string]any
	lastAlert  []map[string]any
	lastBearer string
}

func (l *lapi) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/watchers/login":
			l.logins.Add(1)
			_ = json.NewDecoder(r.Body).Decode(&l.lastLogin)
			if l.lastLogin["password"] != "secret" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"ent: machine not found"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 200, "expire": time.Now().Add(time.Hour).Format(time.RFC3339), "token": "tok" + string(rune('0'+l.logins.Load()))})
		case "/v1/alerts":
			l.alerts.Add(1)
			l.lastBearer = r.Header.Get("Authorization")
			if l.reject.Load() > 0 {
				l.reject.Add(-1)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"token expired"}`))
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&l.lastAlert)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`["1"]`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func TestCrowdSecBan(t *testing.T) {
	l := &lapi{}
	srv := httptest.NewServer(l.handler(t))
	defer srv.Close()
	c, err := New(Config{URL: srv.URL, Login: "netmore", Password: "secret", Whitelists: "-"}, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	err = c.Ban(context.Background(), ban.Request{IP: netip.MustParseAddr("198.51.100.7"), Kind: "scan_report", Reason: "Scan from 198.51.100.7\nmore", Duration: 6 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if l.lastLogin["machine_id"] != "netmore" || len(l.lastLogin["scenarios"].([]any)) != len(Scenarios) {
		t.Errorf("login body %v", l.lastLogin)
	}
	if l.lastBearer != "Bearer tok1" {
		t.Errorf("authorization %q", l.lastBearer)
	}
	if len(l.lastAlert) != 1 {
		t.Fatalf("alerts %v", l.lastAlert)
	}
	a := l.lastAlert[0]
	src := a["source"].(map[string]any)
	dec := a["decisions"].([]any)[0].(map[string]any)
	if a["scenario"] != "netmore/scan_report" || a["scenario_version"] != "v1.2.3" || a["message"] != "netmore: Scan from 198.51.100.7 more" ||
		a["remediation"] != true || a["leakspeed"] != "0" || a["events_count"] != float64(1) {
		t.Errorf("alert %v", a)
	}
	for _, k := range []string{"scenario_hash", "start_at", "stop_at", "capacity", "simulated", "events"} {
		if _, ok := a[k]; !ok {
			t.Errorf("required field %s missing", k)
		}
	}
	if src["scope"] != "Ip" || src["value"] != "198.51.100.7" || src["ip"] != "198.51.100.7" {
		t.Errorf("source %v", src)
	}
	// Not shared with CrowdSec Central unless crowdsec.share is set.
	if dec["type"] != "ban" || dec["scope"] != "Ip" || dec["value"] != "198.51.100.7" || dec["duration"] != "6h0m0s" ||
		dec["origin"] != "cscli" || dec["scenario"] != "netmore/scan_report" {
		t.Errorf("decision %v", dec)
	}
	// The token is reused.
	if err := c.Ban(context.Background(), ban.Request{IP: netip.MustParseAddr("2001:db8::7"), Kind: "ssh_bruteforce"}); err != nil {
		t.Fatal(err)
	}
	if l.logins.Load() != 1 || l.lastAlert[0]["decisions"].([]any)[0].(map[string]any)["duration"] != "24h0m0s" {
		t.Errorf("logins %d alert %v", l.logins.Load(), l.lastAlert)
	}
	// A source's IPv6 network is a Range decision next to its address.
	r := ban.Request{IP: netip.MustParseAddr("2001:db8:1:2::7"), Net: netip.MustParsePrefix("2001:db8:1:2::/64"), Kind: "scan_report"}
	if err := c.Ban(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	decs := l.lastAlert[0]["decisions"].([]any)
	if len(decs) != 2 || decs[1].(map[string]any)["scope"] != "Range" || decs[1].(map[string]any)["value"] != "2001:db8:1:2::/64" {
		t.Errorf("decisions %v", decs)
	}
}

func TestCrowdSecRelogin(t *testing.T) {
	l := &lapi{}
	srv := httptest.NewServer(l.handler(t))
	defer srv.Close()
	c, _ := New(Config{URL: srv.URL, Login: "netmore", Password: "secret"}, "")
	r := ban.Request{IP: netip.MustParseAddr("192.0.2.1"), Kind: "scan_alert"}
	if err := c.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.reject.Store(1)
	if err := c.Ban(context.Background(), r); err != nil {
		t.Fatalf("one 401 must be retried after a new login: %v", err)
	}
	if l.logins.Load() != 2 || l.lastBearer != "Bearer tok2" {
		t.Errorf("logins %d bearer %q", l.logins.Load(), l.lastBearer)
	}
	l.reject.Store(5)
	if err := c.Ban(context.Background(), r); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("persistent 401: %v", err)
	}

	bad, _ := New(Config{URL: srv.URL, Login: "netmore", Password: "wrong"}, "")
	if err := bad.Ban(context.Background(), r); err == nil || !strings.Contains(err.Error(), "machine not found") || !strings.Contains(err.Error(), "cscli machines list") {
		t.Errorf("rejected login: %v", err)
	}
}

func TestCredentialsFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "crowdsec.yaml")
	if err := os.WriteFile(p, []byte("url: http://0.0.0.0:8080\nlogin: netmore\npassword: fromfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{Credentials: p}, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.URL() != "http://127.0.0.1:8080" || c.login != "netmore" || c.password != "fromfile" {
		t.Errorf("client %+v", c)
	}
	c, _ = New(Config{Credentials: p, Password: "override", URL: "https://lapi.example:8443/"}, "")
	if c.password != "override" || c.URL() != "https://lapi.example:8443" {
		t.Errorf("override: %+v", c)
	}
	if _, err := New(Config{}, ""); err == nil {
		t.Error("missing credentials accepted")
	}
	if _, err := New(Config{Login: "a", Password: "b", URL: "lapi:8080"}, ""); err == nil {
		t.Error("URL without scheme accepted")
	}
}

func TestShareAndWhitelists(t *testing.T) {
	l := &lapi{}
	srv := httptest.NewServer(l.handler(t))
	defer srv.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "whitelists.yaml"), []byte("name: crowdsecurity/whitelists\nwhitelist:\n  reason: private ranges\n  ip: [\"::1\"]\n  cidr: [\"192.168.0.0/16\", \"10.0.0.0/8\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other.yaml"), []byte("filter: evt.X\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, _ := New(Config{URL: srv.URL, Login: "netmore", Password: "secret", Whitelists: dir, Share: true}, "")
	err := c.Ban(context.Background(), ban.Request{IP: netip.MustParseAddr("10.1.2.3"), Kind: "scan_report"})
	if !errors.Is(err, ban.ErrIgnored) || !strings.Contains(err.Error(), "10.0.0.0/8") || l.alerts.Load() != 0 {
		t.Fatalf("whitelisted: %v (alerts %d)", err, l.alerts.Load())
	}
	if why, ok := c.Exempt(netip.MustParseAddr("::1")); !ok || !strings.HasPrefix(why, "CrowdSec whitelist ") || !strings.HasSuffix(why, "(::1/128)") {
		t.Errorf("Exempt(::1) = %q, %v", why, ok)
	}
	if _, ok := c.Exempt(netip.MustParseAddr("198.51.100.9")); ok {
		t.Error("198.51.100.9 exempt")
	}
	if err := c.Ban(context.Background(), ban.Request{IP: netip.MustParseAddr("198.51.100.9"), Kind: "scan_report"}); err != nil {
		t.Fatal(err)
	}
	if o := l.lastAlert[0]["decisions"].([]any)[0].(map[string]any)["origin"]; o != "crowdsec" {
		t.Errorf("share: origin %v", o)
	}
	// ::1 is whitelisted, so ::/64 is not banned whole.
	err = c.Ban(context.Background(), ban.Request{IP: netip.MustParseAddr("::2"), Net: netip.MustParsePrefix("::/64"), Kind: "scan_report"})
	if !errors.Is(err, ban.ErrAddressOnly) || len(l.lastAlert[0]["decisions"].([]any)) != 1 {
		t.Errorf("overlapping whitelist: %v, %v", err, l.lastAlert[0]["decisions"])
	}
}

// The LAPI never redirects; a redirect must not carry the machine's
// password or token elsewhere.
func TestLoginDoesNotFollowRedirects(t *testing.T) {
	var reached atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer other.Close()
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer lapi.Close()
	c, err := New(Config{URL: lapi.URL, Login: "netmore", Password: "secret", Whitelists: "-"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(context.Background()); err == nil || reached.Load() {
		t.Fatalf("login err=%v, other host reached=%v", err, reached.Load())
	}
}
