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

	"github.com/romeq/netmore/internal/netgroup"
)

// Request asks a backend to block IP, and Net when it is valid, for
// Duration. Net is the network IP's source can use any address of (an IPv6
// /64). Backends that own their ban time (fail2ban's bantime) ignore
// Duration.
type Request struct {
	IP       netip.Addr
	Net      netip.Prefix
	Kind     string
	Reason   string
	Duration time.Duration
}

// ErrIgnored wraps the error a backend returns when the admin told the
// blocking system never to ban this address (fail2ban ignoreip, CrowdSec
// whitelists). It is not a failure.
var ErrIgnored = errors.New("ignored")

// ErrAddressOnly wraps the error a backend returns when it banned IP but
// not Net, for example because an address the admin exempted is in Net. It
// is not a failure.
var ErrAddressOnly = errors.New("banned the address only")

type Backend interface {
	Name() string
	Ban(ctx context.Context, r Request) error
	Close()
}

type Result struct {
	Backend string
	// Net is the network the backend was asked to ban along with the
	// address; it banned it unless Err wraps ErrAddressOnly.
	Net netip.Prefix
	// Duration is how long the backend was told to ban, or 0 when it decides
	// that itself.
	Duration time.Duration
	Err      error
}

// timed marks backends that ban for Request.Duration.
type timed interface{ Timed() bool }

// NetBanned reports whether the backend banned r.Net as well.
func (r Result) NetBanned() bool { return r.Net.IsValid() && r.Err == nil }

// Manager fans a ban out to every configured backend and suppresses repeats
// for the same address or network within recheck.
type Manager struct {
	backends []Backend
	recheck  time.Duration
	duration time.Duration
	mu       sync.Mutex
	banned   map[netip.Addr]time.Time
	nets     map[netip.Prefix]time.Time
}

func NewManager(recheck, duration time.Duration, backends ...Backend) *Manager {
	if recheck <= 0 {
		recheck = 10 * time.Minute
	}
	if duration <= 0 {
		duration = 24 * time.Hour
	}
	return &Manager{backends: backends, recheck: recheck, duration: duration, banned: map[netip.Addr]time.Time{}, nets: map[netip.Prefix]time.Time{}}
}

// Ban asks every backend to block ip and, when it holds more than ip, net.
// skipped is true when both were already handled within the recheck
// interval; a network handled already is left out of the request. When
// every backend fails, both are forgotten so the next event retries.
func (m *Manager) Ban(ctx context.Context, ip netip.Addr, net netip.Prefix, kind, reason string) (results []Result, skipped bool) {
	m.mu.Lock()
	newIP, newNet := !recent(m.banned, ip, m.recheck), netgroup.Wide(net) && !recent(m.nets, net, m.recheck)
	if !newIP && !newNet {
		m.mu.Unlock()
		return nil, true
	}
	now := time.Now()
	if newIP {
		m.banned[ip] = now
	}
	if newNet {
		m.nets[net] = now
	} else {
		net = netip.Prefix{}
	}
	prune(m.banned, m.recheck)
	prune(m.nets, m.recheck)
	m.mu.Unlock()

	req := Request{IP: ip, Net: net, Kind: kind, Reason: reason, Duration: m.duration}
	failed := 0
	for _, b := range m.backends {
		err := b.Ban(ctx, req)
		if err != nil && !errors.Is(err, ErrIgnored) && !errors.Is(err, ErrAddressOnly) {
			failed++
		}
		res := Result{Backend: b.Name(), Net: net, Err: err}
		if t, ok := b.(timed); ok && t.Timed() {
			res.Duration = req.Duration
		}
		results = append(results, res)
	}
	if failed == len(m.backends) && failed > 0 {
		m.mu.Lock()
		if newIP {
			delete(m.banned, ip)
		}
		if newNet {
			delete(m.nets, net)
		}
		m.mu.Unlock()
	}
	return results, false
}

func recent[K comparable](seen map[K]time.Time, k K, within time.Duration) bool {
	t, ok := seen[k]
	return ok && time.Since(t) < within
}

// prune forgets, once seen grows large, what was banned more than within ago.
func prune[K comparable](seen map[K]time.Time, within time.Duration) {
	if len(seen) <= 50000 {
		return
	}
	for k, t := range seen {
		if time.Since(t) > within {
			delete(seen, k)
		}
	}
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
