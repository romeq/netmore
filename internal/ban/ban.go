// Package ban sends ban requests to the blocking systems a host already
// runs: fail2ban, CrowdSec, or any command (CSF, firewalld, ipset, a
// script). NetMore never manages firewall rules itself.
package ban

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

// Request asks a backend to block IP for Duration. Backends that own their
// ban time (fail2ban's bantime) ignore Duration.
type Request struct {
	IP       netip.Addr
	Kind     string
	Reason   string
	Duration time.Duration
}

// ErrIgnored wraps the error a backend returns when the admin told the
// blocking system never to ban this address (fail2ban ignoreip, CrowdSec
// whitelists). It is not a failure.
var ErrIgnored = errors.New("ignored")

type Backend interface {
	Name() string
	Ban(ctx context.Context, r Request) error
	Close()
}

type Result struct {
	Backend string
	Err     error
}

// Manager fans a ban out to every configured backend and suppresses repeats
// for the same address within recheck.
type Manager struct {
	backends []Backend
	recheck  time.Duration
	duration time.Duration
	mu       sync.Mutex
	banned   map[netip.Addr]time.Time
}

func NewManager(recheck, duration time.Duration, backends ...Backend) *Manager {
	if recheck <= 0 {
		recheck = 10 * time.Minute
	}
	if duration <= 0 {
		duration = 24 * time.Hour
	}
	return &Manager{backends: backends, recheck: recheck, duration: duration, banned: map[netip.Addr]time.Time{}}
}

// Ban asks every backend to block ip. skipped is true when ip was already
// handled within the recheck interval. When every backend fails, ip is
// forgotten so the next event retries.
func (m *Manager) Ban(ctx context.Context, ip netip.Addr, kind, reason string) (results []Result, skipped bool) {
	m.mu.Lock()
	if t, ok := m.banned[ip]; ok && time.Since(t) < m.recheck {
		m.mu.Unlock()
		return nil, true
	}
	m.banned[ip] = time.Now()
	if len(m.banned) > 50000 {
		for k, t := range m.banned {
			if time.Since(t) > m.recheck {
				delete(m.banned, k)
			}
		}
	}
	m.mu.Unlock()

	req := Request{IP: ip, Kind: kind, Reason: reason, Duration: m.duration}
	failed := 0
	for _, b := range m.backends {
		err := b.Ban(ctx, req)
		if err != nil && !errors.Is(err, ErrIgnored) {
			failed++
		}
		results = append(results, Result{Backend: b.Name(), Err: err})
	}
	if failed == len(m.backends) && failed > 0 {
		m.mu.Lock()
		delete(m.banned, ip)
		m.mu.Unlock()
	}
	return results, false
}

func (m *Manager) Names() []string {
	var n []string
	for _, b := range m.backends {
		n = append(n, b.Name())
	}
	return n
}

func (m *Manager) Close() {
	for _, b := range m.backends {
		b.Close()
	}
}
