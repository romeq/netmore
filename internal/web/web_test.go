package web

import (
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/config"
	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

const password = "correct horse battery staple"

// hostile is text a scanner could get into the store: markup, a URL scheme,
// a terminal escape and a bidirectional override.
const hostile = `<script>alert(1)</script>"'><img src=x onerror=alert(2)><a href="javascript:alert(3)">` + "\u202e\x1b[2J"

func newServer(t *testing.T, events ...*event.Event) *Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	if len(events) > 0 {
		st, err := event.OpenStore(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if err := st.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		st.Close()
	}
	s, err := New(Config{Store: path, Password: password, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func request(s *Server, method, target, pass string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	if pass != "" {
		r.SetBasicAuth("netmore", pass)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func get(t *testing.T, s *Server, target string) string {
	t.Helper()
	w := request(s, http.MethodGet, target, password)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", target, w.Code, w.Body)
	}
	if ct := w.Header().Get("Content-Type"); target != "/style.css" && ct != "text/html; charset=utf-8" {
		t.Errorf("GET %s: Content-Type %q", target, ct)
	}
	return w.Body.String()
}

var (
	now    = time.Now().Add(-time.Hour).Truncate(time.Second)
	victim = "203.0.113.50"
)

func scanReport(src string, at time.Time) *event.Event {
	return &event.Event{ID: "s-" + strings.ReplaceAll(src, ".", "_"), Kind: event.ScanReport, Time: at, Source: src,
		Severity: event.High, Host: "web1", Title: "web1: " + src + " scanned 1000 ports, 2 open",
		Summary: "Scanner saw 22/tcp and 80/tcp",
		Details: "Nmap scan report for 192.0.2.10\nPORT   STATE SERVICE\n22/tcp open  ssh",
		Origin:  &event.Origin{IP: src, Country: "Finland"},
		Scan: &scan.Report{ID: "s-" + src, Final: true, Source: netip.MustParseAddr(src), Start: at, End: at,
			PortsProbed: 1000, Command: "nmap -sS 192.0.2.10",
			Techniques: []scan.TechniqueSummary{{Name: "TCP SYN scan", Flag: "-sS"}}}}
}

func failures(src string, at time.Time) *event.Event {
	return &event.Event{ID: "ssh_failures-1", Kind: event.SSHFailures, Time: at, Source: src, Severity: event.Low,
		Host: "web1", Title: "3 failed SSH logins from " + src,
		Followup: &event.Followup{Entries: []event.Entry{followup.FailureEntry(at, "root", "password", 3)}}}
}

// hostileEvents carry hostile text in every field a page shows.
func hostileEvents() []*event.Event {
	at := now
	o := &event.Origin{IP: victim, ReverseDNS: []string{hostile}, Country: hostile, City: hostile, ASN: 64500,
		ASOrg: hostile, Network: hostile, OSGuess: hostile, MAC: hostile, Indexer: hostile}
	rep := scanReport(victim, at)
	rep.Title, rep.Summary, rep.Details, rep.Host, rep.Origin = hostile, hostile, hostile, hostile, o
	rep.Actions = []string{hostile, "banned"}
	rep.Ban = &event.BanOutcome{State: event.BanDone, Reason: hostile}
	login := &event.Event{ID: "ssh_login-1", Kind: event.SSHLogin, Time: at.Add(time.Minute), Source: victim,
		Severity: event.Critical, Host: hostile, Title: hostile, Summary: hostile, Origin: o,
		SSH: &sshmon.Finding{Kind: sshmon.FindLogin, Entry: sshmon.Entry{Time: at.Add(time.Minute), Type: sshmon.Accepted, User: hostile,
			Method: hostile, Addr: netip.MustParseAddr(victim), Detail: hostile}}}
	ret := &event.Event{ID: "scan_return-1", Kind: event.ScanReturn, Time: at.Add(2 * time.Minute), Source: victim,
		Severity: event.Medium, Title: hostile, Followup: &event.Followup{Indexer: hostile, Entries: []event.Entry{
			{Kind: event.EntryData, Proto: "tcp", Port: 80, First: at.Add(2 * time.Minute), Last: at.Add(2 * time.Minute),
				Count: 2, Samples: []string{hostile, hostile}, Text: hostile}}}}
	// A source and an ID that make no link: whoever can write the store could
	// put anything there.
	odd := &event.Event{ID: hostile, Kind: event.Kind(hostile), Time: at, Source: hostile, Severity: event.Low,
		Title: hostile, Summary: hostile}
	return []*event.Event{rep, login, ret, odd}
}

var (
	tagRe  = regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9-]*)([^<>]*)>`)
	attrRe = regexp.MustCompile(`\s([^\s="'<>/]+)\s*(?:=\s*("[^"]*"|'[^']*'|[^\s>]+))?`)
	// The elements the templates use; anything else came from data.
	allowedTags  = map[string]bool{}
	allowedAttrs = map[string]bool{}
)

func init() {
	for _, t := range strings.Fields(`html head meta title link body header nav main footer section article aside
		h1 h2 h3 p a ol ul li dl dt dd pre code span div time details summary svg g rect`) {
		allowedTags[t] = true
	}
	for _, a := range strings.Fields(`lang charset name content rel href class id title datetime role aria-label
		aria-current aria-hidden viewbox preserveaspectratio x y width height`) {
		allowedAttrs[a] = true
	}
}

// inert fails unless every element and attribute in page is one the
// templates use, links stay on this site, and no control character or
// bidirectional override is left.
func inert(t *testing.T, name, page string) {
	t.Helper()
	if !strings.HasPrefix(page, "<!DOCTYPE html>") {
		t.Errorf("%s: not an HTML page: %.80q", name, page)
	}
	for _, m := range tagRe.FindAllStringSubmatch(page, -1) {
		tag := strings.ToLower(m[2])
		if !allowedTags[tag] {
			t.Errorf("%s: element <%s> on the page", name, tag)
		}
		for _, a := range attrRe.FindAllStringSubmatch(m[3], -1) {
			attr := strings.ToLower(a[1])
			if !allowedAttrs[attr] {
				t.Errorf("%s: attribute %s on <%s>", name, attr, tag)
			}
			v := strings.Trim(a[2], `"'`)
			if attr == "href" && v != "#main" && (!strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//")) {
				t.Errorf("%s: %s=%q leaves the site", name, attr, v)
			}
		}
	}
	if strings.ContainsFunc(page, func(r rune) bool {
		return r < 0x20 && r != '\n' && r != '\t' || r == 0x7f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
	}) {
		t.Errorf("%s: control or bidirectional characters on the page", name)
	}
}

func TestStoredTextIsInert(t *testing.T) {
	s := newServer(t, hostileEvents()...)
	pages := map[string]string{
		"index":          "/?since=all",
		"index filtered": "/?since=all&kind=ssh_login&severity=low",
		"report":         "/events/s-" + strings.ReplaceAll(victim, ".", "_"),
		"login":          "/events/ssh_login-1",
		"return":         "/events/scan_return-1",
		"source":         "/sources/" + victim,
	}
	for name, target := range pages {
		page := get(t, s, target)
		inert(t, name, page)
		if !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("%s: hostile text not shown escaped:\n%s", name, page)
		}
	}
}

func TestPages(t *testing.T) {
	s := newServer(t, scanReport(victim, now), failures(victim, now.Add(time.Minute)),
		scanReport("198.51.100.7", now.Add(-48*time.Hour)))

	index := get(t, s, "/")
	for _, want := range []string{"web1: 203.0.113.50 scanned 1000 ports", `href="/sources/203.0.113.50"`,
		`href="/events/s-203_0_113_50"`, "3 failed SSH logins"} {
		if !strings.Contains(index, want) {
			t.Errorf("index lacks %q:\n%s", want, index)
		}
	}
	if strings.Contains(index, "198.51.100.7") {
		t.Errorf("index shows an event older than its 24h window:\n%s", index)
	}
	if all := get(t, s, "/?since=all"); !strings.Contains(all, "198.51.100.7") {
		t.Errorf("index with since=all lacks the older event:\n%s", all)
	}
	if high := get(t, s, "/?severity=high"); strings.Contains(high, "3 failed SSH logins") {
		t.Errorf("severity=high shows a low event:\n%s", high)
	}
	if kind := get(t, s, "/?kind=ssh_failures"); strings.Contains(kind, "scanned 1000 ports") {
		t.Errorf("kind=ssh_failures shows a scan report:\n%s", kind)
	}

	ev := get(t, s, "/events/s-203_0_113_50")
	for _, want := range []string{"Nmap scan report for 192.0.2.10\nPORT   STATE SERVICE", "Scanner saw 22/tcp", "Finland"} {
		if !strings.Contains(ev, want) {
			t.Errorf("event page lacks %q:\n%s", want, ev)
		}
	}

	src := get(t, s, "/sources/203.0.113.50")
	for _, want := range []string{"came back and tried to log in", "3 failures: root×3", "Nmap scan report for 192.0.2.10",
		`href="/events/s-203_0_113_50"`} {
		if !strings.Contains(src, want) {
			t.Errorf("source page lacks %q:\n%s", want, src)
		}
	}

	css := request(s, http.MethodGet, "/style.css", password)
	if css.Code != http.StatusOK || !strings.HasPrefix(css.Header().Get("Content-Type"), "text/css") {
		t.Errorf("style.css: %d %q", css.Code, css.Header().Get("Content-Type"))
	}
}

func TestMissingStore(t *testing.T) {
	s := newServer(t)
	if page := get(t, s, "/"); !strings.Contains(page, "No events") {
		t.Errorf("index without a store:\n%s", page)
	}
	if w := request(s, http.MethodGet, "/sources/"+victim, password); w.Code != http.StatusNotFound {
		t.Errorf("source without a store: %d", w.Code)
	}
}

func TestRequiresPassword(t *testing.T) {
	s := newServer(t, scanReport(victim, now))
	for _, target := range []string{"/", "/style.css", "/events/s-203_0_113_50", "/sources/" + victim, "/nowhere"} {
		for _, pass := range []string{"", "wrong password", password + " "} {
			w := request(s, http.MethodGet, target, pass)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("GET %s with password %q: %d", target, pass, w.Code)
			}
			if !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Basic ") {
				t.Errorf("GET %s: no Basic challenge", target)
			}
			if strings.Contains(w.Body.String(), victim) {
				t.Errorf("GET %s without the password shows stored events", target)
			}
		}
	}
	// Those were failBurst failed logins: a fresh server for the right one.
	if w := request(newServer(t), http.MethodGet, "/", password); w.Code != http.StatusOK {
		t.Errorf("GET / with the password: %d", w.Code)
	}
}

func TestFailedLoginsLockOut(t *testing.T) {
	s := newServer(t)
	clock := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	for i := range failBurst {
		if w := request(s, http.MethodGet, "/", "guess"); w.Code != http.StatusUnauthorized {
			t.Fatalf("failed login %d: %d", i+1, w.Code)
		}
	}
	// Locked: the right password is refused too, or a guesser would learn
	// from the answer which guess was right.
	for _, pass := range []string{"guess", password} {
		w := request(s, http.MethodGet, "/", pass)
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
			t.Errorf("password %q while locked: %d, Retry-After %q", pass, w.Code, w.Header().Get("Retry-After"))
		}
	}
	// Requests without credentials are not counted and still get the challenge.
	if w := request(s, http.MethodGet, "/", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no credentials while locked: %d", w.Code)
	}
	clock = clock.Add(failEvery)
	if w := request(s, http.MethodGet, "/", password); w.Code != http.StatusOK {
		t.Errorf("right password after %s: %d", failEvery, w.Code)
	}
	if w := request(s, http.MethodGet, "/", "guess"); w.Code != http.StatusUnauthorized {
		t.Errorf("one more guess: %d", w.Code)
	}
	if w := request(s, http.MethodGet, "/", "guess"); w.Code != http.StatusTooManyRequests {
		t.Errorf("a second guess before the next refill: %d", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	s := newServer(t, scanReport(victim, now))
	cases := []struct {
		method, target, pass string
		code                 int
	}{
		{http.MethodGet, "/", password, http.StatusOK},
		{http.MethodGet, "/style.css", password, http.StatusOK},
		{http.MethodGet, "/", "", http.StatusUnauthorized},
		{http.MethodGet, "/nowhere", password, http.StatusNotFound},
		{http.MethodGet, "/events/nothing", password, http.StatusNotFound},
		{http.MethodGet, "/?since=1y", password, http.StatusBadRequest},
		{http.MethodPost, "/", password, http.StatusMethodNotAllowed},
	}
	for _, c := range cases {
		w := request(s, c.method, c.target, c.pass)
		if w.Code != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.target, w.Code, c.code)
		}
		h := w.Header()
		csp := h.Get("Content-Security-Policy")
		for _, d := range []string{"default-src 'none'", "style-src 'self'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, d) {
				t.Errorf("%s %s: CSP %q lacks %q", c.method, c.target, csp, d)
			}
		}
		if strings.Contains(csp, "script-src") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s %s: CSP %q allows scripts or unsafe sources", c.method, c.target, csp)
		}
		for k, want := range map[string]string{
			"X-Content-Type-Options":       "nosniff",
			"X-Frame-Options":              "DENY",
			"Referrer-Policy":              "no-referrer",
			"Cache-Control":                "no-store",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
		} {
			if got := h.Get(k); got != want {
				t.Errorf("%s %s: %s = %q, want %q", c.method, c.target, k, got, want)
			}
		}
	}
}

func TestOnlyReads(t *testing.T) {
	s := newServer(t, scanReport(victim, now))
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		for _, target := range []string{"/", "/events/s-203_0_113_50", "/sources/" + victim} {
			if w := request(s, m, target, password); w.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: %d", m, target, w.Code)
			}
		}
	}
	if w := request(s, http.MethodHead, "/", password); w.Code != http.StatusOK {
		t.Errorf("HEAD /: %d", w.Code)
	}
}

func TestRejectsBadInput(t *testing.T) {
	s := newServer(t, scanReport(victim, now))
	for target, code := range map[string]int{
		"/?since=1y":                          http.StatusBadRequest,
		"/?since=24h&since=7d":                http.StatusBadRequest,
		"/?kind=" + "%3Cscript%3E":            http.StatusBadRequest,
		"/?severity=urgent":                   http.StatusBadRequest,
		"/sources/not-an-address":             http.StatusNotFound,
		"/sources/fe80::1%25eth0":             http.StatusNotFound,
		"/sources/192.0.2.99":                 http.StatusNotFound,
		"/events/" + "%2E%2E%2Fetc%2Fpasswd":  http.StatusNotFound,
		"/events/" + strings.Repeat("a", 200): http.StatusNotFound,
		"/events/a%3Cb":                       http.StatusNotFound,
	} {
		w := request(s, http.MethodGet, target, password)
		if w.Code != code {
			t.Errorf("GET %s: %d, want %d", target, w.Code, code)
		}
		if strings.Contains(w.Body.String(), "<script") || strings.Contains(w.Body.String(), "passwd") {
			t.Errorf("GET %s echoes the request: %s", target, w.Body)
		}
	}
}

func TestNewRefusesWeakSetup(t *testing.T) {
	store := filepath.Join(t.TempDir(), "events.jsonl")
	for _, pw := range []string{"", "short", strings.Repeat("x", MinPasswordLength-1)} {
		if _, err := New(Config{Store: store, Password: pw}); err == nil {
			t.Errorf("New accepted the password %q", pw)
		}
	}
	if _, err := New(Config{Password: password}); err == nil {
		t.Error("New accepted no store path")
	}
}

// TestTemplatesCarryNoCode keeps scripts, inline styles and event handlers
// out of the templates (the CSP would block them anyway), and the types that
// turn html/template's escaping off out of the package.
func TestTemplatesCarryNoCode(t *testing.T) {
	markup := regexp.MustCompile(`(?i)<script|<style|<iframe|<object|<embed|<base|\sstyle\s*=|\son[a-z]+\s*=|javascript:|data:|\bsafe[A-Z]`)
	unescaped := regexp.MustCompile(`template\.(HTML|HTMLAttr|JS|JSStr|CSS|URL|Srcset)\b`)
	check := func(fsys fs.FS, re *regexp.Regexp, want func(string) bool) {
		err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !want(path) {
				return err
			}
			b, err := fs.ReadFile(fsys, path)
			if err != nil {
				return err
			}
			if m := re.Find(b); m != nil {
				t.Errorf("%s contains %q", path, m)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check(files, markup, func(string) bool { return true })
	check(os.DirFS("."), unescaped, func(p string) bool {
		return strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go")
	})
}

func TestSessionIdleMatchesConfig(t *testing.T) {
	if want := config.Default().Detection.SessionIdle; DefaultSessionIdle != want {
		t.Errorf("DefaultSessionIdle = %s, detection.session_idle defaults to %s", DefaultSessionIdle, want)
	}
}
