// Package web serves a read-only view of NetMore's event store over HTTP:
// recent events, one event, and what one source did.
//
// Nearly everything it shows was shaped by whoever scanned or logged in to
// the host: request lines, banners, user names, reverse DNS. So pages are
// rendered on the server by html/template, which escapes every value for
// where it lands, they carry no JavaScript and no inline styles, and they are
// served under a Content-Security-Policy that would run no script even if
// escaping failed. Control characters and bidirectional overrides are
// replaced as in the terminal. Every request needs the password, nothing can
// be changed through it, and the store is only read.
package web

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/romeq/netmore/internal/event"
)

//go:embed templates/*.html static/style.css
var files embed.FS

const (
	MinPasswordLength  = 16
	DefaultSessionIdle = 90 * time.Second

	// Failed logins draw from a bucket of failBurst that refills one every
	// failEvery; while it is empty every login is refused, the right one too.
	failBurst = 10
	failEvery = 6 * time.Second
	// readers is how many requests read the store at once.
	readers = 2
)

// securityHeaders go on every response, errors and refusals included.
var securityHeaders = map[string]string{
	// No scripts, frames, plugins, fonts, images or form submissions; the
	// one stylesheet is on this site.
	"Content-Security-Policy":      "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
	"X-Content-Type-Options":       "nosniff",
	"X-Frame-Options":              "DENY",
	"Referrer-Policy":              "no-referrer",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Permissions-Policy":           "camera=(), microphone=(), geolocation=(), usb=(), payment=()",
	// Pages hold who logged in from where: keep them out of caches.
	"Cache-Control": "no-store",
}

type Config struct {
	Store       string        // NetMore's events.jsonl (store.path)
	Password    string        // HTTP basic auth password; any user name
	SessionIdle time.Duration // detection.session_idle; DefaultSessionIdle when zero
	Version     string        // shown in the page footer
	Logger      *slog.Logger
}

type Server struct {
	cfg   Config
	log   *slog.Logger
	hash  [sha256.Size]byte
	pages map[string]*template.Template
	css   []byte
	mux   *http.ServeMux
	sem   chan struct{}
	now   func() time.Time

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func New(cfg Config) (*Server, error) {
	if cfg.Store == "" {
		return nil, errors.New("no event store path")
	}
	if len(cfg.Password) < MinPasswordLength {
		return nil, errors.New("the password needs at least " + strconv.Itoa(MinPasswordLength) +
			" characters (openssl rand -base64 24 makes one)")
	}
	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = DefaultSessionIdle
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	s := &Server{cfg: cfg, log: cfg.Logger, hash: sha256.Sum256([]byte(cfg.Password)), pages: map[string]*template.Template{},
		sem: make(chan struct{}, readers), now: time.Now, tokens: failBurst}
	for _, name := range []string{"index.html", "event.html", "source.html", "error.html"} {
		t, err := template.ParseFS(files, "templates/base.html", "templates/"+name)
		if err != nil {
			return nil, err
		}
		s.pages[name] = t
	}
	var err error
	if s.css, err = files.ReadFile("static/style.css"); err != nil {
		return nil, err
	}
	s.mux = http.NewServeMux()
	// GET patterns answer HEAD too; other methods get 405.
	s.mux.HandleFunc("GET /{$}", s.index)
	s.mux.HandleFunc("GET /events/{id}", s.event)
	s.mux.HandleFunc("GET /sources/{addr}", s.source)
	s.mux.HandleFunc("GET /style.css", s.style)
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	if _, pass, ok := r.BasicAuth(); ok {
		now := s.now()
		if !s.loginAllowed(now) {
			w.Header().Set("Retry-After", strconv.Itoa(int(failEvery/time.Second)))
			http.Error(w, "Too many failed logins. Try again later.", http.StatusTooManyRequests)
			return
		}
		sum := sha256.Sum256([]byte(pass))
		if subtle.ConstantTimeCompare(sum[:], s.hash[:]) == 1 {
			s.mux.ServeHTTP(w, r)
			return
		}
		s.loginFailed(now)
		s.log.Warn("failed login", "remote", r.RemoteAddr)
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="NetMore", charset="UTF-8"`)
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

func (s *Server) refill(now time.Time) {
	if !s.last.IsZero() && now.After(s.last) {
		s.tokens = min(failBurst, s.tokens+float64(now.Sub(s.last))/float64(failEvery))
	}
	if now.After(s.last) {
		s.last = now
	}
}

func (s *Server) loginAllowed(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refill(now)
	return s.tokens >= 1
}

func (s *Server) loginFailed(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refill(now)
	s.tokens--
}

func (s *Server) style(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(s.css)
}

// page is what the layout shows on every page.
type page struct {
	Title   string
	Nav     string // the current section of the navigation, if any
	Zone    string
	Version string
}

func (s *Server) page(title string) page {
	return page{Title: title, Zone: s.now().Format("MST (-07:00)"), Version: s.cfg.Version}
}

// render executes a page into a buffer, so a failure is a clean 500, and
// replaces control characters and bidirectional overrides in all of it.
func (s *Server) render(w http.ResponseWriter, status int, name string, data any) {
	var b bytes.Buffer
	if err := s.pages[name].ExecuteTemplate(&b, "base", data); err != nil {
		s.log.Error("rendering a page", "page", name, "err", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, event.SafeText(b.String()))
}

type errorPage struct {
	page
	Message string
}

// fail shows a fixed message: request text is never echoed.
func (s *Server) fail(w http.ResponseWriter, status int, msg string) {
	s.render(w, status, "error.html", errorPage{page: s.page(http.StatusText(status)), Message: msg})
}

func (s *Server) failRead(w http.ResponseWriter, err error) {
	s.log.Error("reading the event store", "path", s.cfg.Store, "err", err)
	s.fail(w, http.StatusInternalServerError, "The event store could not be read. The log of netmore-web says why.")
}
