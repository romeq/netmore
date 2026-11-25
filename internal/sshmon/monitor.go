package sshmon

import (
	"cmp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/netgroup"
)

type Kind string

const (
	FindLogin      Kind = "login"
	FindBruteforce Kind = "bruteforce"
	FindProbe      Kind = "probe"
	FindLogout     Kind = "logout"
	// FindFailure is one failed authentication (Failures holds how many the
	// log line stood for), reported for every failure, below the threshold too.
	FindFailure Kind = "failure"
)

type Finding struct {
	Kind          Kind           `json:"kind"`
	Entry         Entry          `json:"entry"`
	Failures      int            `json:"failures,omitempty"`
	Users         map[string]int `json:"users,omitempty"`
	Since         time.Time      `json:"since,omitzero"`
	PriorFailures int            `json:"prior_failures,omitempty"`
	Nmap          bool           `json:"nmap,omitempty"`
	// Net is the network whose failures were counted together with the
	// entry's address (an IPv6 /64), when it holds more than one address.
	Net string `json:"net,omitempty"`
}

// TopUsers returns the most-tried user names, most frequent first.
func (f Finding) TopUsers(n int) []string {
	type kv struct {
		k string
		v int
	}
	var list []kv
	for k, v := range f.Users {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].v > list[j].v || list[i].v == list[j].v && list[i].k < list[j].k })
	var out []string
	for i, e := range list {
		if i == n {
			break
		}
		out = append(out, e.k+"×"+strconv.Itoa(e.v))
	}
	return out
}

type Config struct {
	Threshold int
	Window    time.Duration
	// FinalCounts emits a closing brute-force finding with the full count
	// when a source goes quiet or on Flush (offline analysis).
	FinalCounts bool
	// Group decides which addresses' failures add up (an IPv6 /64); the
	// zero value counts each address on its own.
	Group netgroup.Grouper
}

type mark struct {
	at time.Time
	n  int
}

type source struct {
	marks   []mark
	users   map[string]int
	next    int
	alerted int
	last    time.Time
	used    int   // t.ops when last touched
	entry   Entry // the latest failure
	net     string
}

type conn struct {
	failed  int
	invalid bool
	user    string
	at      time.Time
	used    int
}

// Any local user can write sshd lines to a syslog file, with any address in
// them, so what the tracker keeps is bounded: past maxSources or maxConns
// the least recently touched tenth is forgotten.
const (
	maxSources    = 10000
	maxConns      = 20000
	maxMarks      = 256 // failure timestamps per source, one per second at most
	maxUsers      = 64  // user names per source
	maxUserLength = 64
)

// Tracker turns sshd log entries into findings: every successful login, a
// brute-force alert when failures from one source cross the threshold (and
// again each time they double), and pre-auth probes such as banner grabs.
type Tracker struct {
	cfg   Config
	src   map[string]*source
	conns map[string]*conn
	emit  func(Finding)
	ops   int
}

func NewTracker(cfg Config, emit func(Finding)) *Tracker {
	if cfg.Threshold <= 0 {
		cfg.Threshold = 5
	}
	if cfg.Window <= 0 {
		cfg.Window = 10 * time.Minute
	}
	return &Tracker{cfg: cfg, src: map[string]*source{}, conns: map[string]*conn{}, emit: emit}
}

func connKey(e Entry) string { return e.Remote + "#" + strconv.Itoa(e.Port) }

// sourceKey names the source whose failures e adds to, and returns its
// network when that holds more than one address.
func (t *Tracker) sourceKey(e Entry) (key, net string) {
	if !e.Addr.IsValid() {
		return e.Remote, ""
	}
	if g := t.cfg.Group.Of(e.Addr); netgroup.Wide(g) {
		return g.String(), g.String()
	}
	return e.Remote, ""
}

func (t *Tracker) Handle(e Entry) {
	if t.ops++; t.ops%512 == 0 {
		t.gc(e.Time)
	}
	switch e.Type {
	case Accepted:
		key, net := t.sourceKey(e)
		prior, users := t.failures(key, e.Time)
		delete(t.conns, connKey(e))
		f := Finding{Kind: FindLogin, Entry: e, PriorFailures: prior, Users: users}
		if prior > 0 {
			f.Net = net
		}
		t.emit(f)
	case Failed:
		c := t.conn(e)
		c.failed += e.Repeat
		c.user = e.User
		t.fail(e, e.Repeat)
	case InvalidUser:
		c := t.conn(e)
		c.invalid = true
		c.user = e.User
	case PreauthClose, MaxAuth:
		k := connKey(e)
		c := t.conns[k]
		delete(t.conns, k)
		if e.Type == MaxAuth {
			return
		}
		switch {
		case c != nil && c.failed == 0:
			if e.User == "" {
				e.User = c.user
			}
			t.fail(e, 1)
		case c == nil && e.User != "":
			t.fail(e, 1)
		case c == nil:
			t.emit(Finding{Kind: FindProbe, Entry: e})
		}
	case NotAllowed:
		t.fail(e, e.Repeat)
	case NoIdent, BadBanner, Negotiation, Timeout:
		t.emit(Finding{Kind: FindProbe, Entry: e, Nmap: strings.Contains(e.Detail, "Nmap")})
	case Logout:
		t.emit(Finding{Kind: FindLogout, Entry: e})
	}
}

func (t *Tracker) conn(e Entry) *conn {
	k := connKey(e)
	c := t.conns[k]
	if c == nil {
		if len(t.conns) >= maxConns {
			evictOldest(t.conns, func(c *conn) int { return c.used }, nil)
		}
		c = &conn{at: e.Time}
		t.conns[k] = c
	}
	c.used = t.ops
	return c
}

// evictOldest deletes the least recently used tenth of m, calling gone (if
// set) for each.
func evictOldest[V any](m map[string]V, used func(V) int, gone func(string, V)) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Compare(used(m[a]), used(m[b])) })
	for _, k := range keys[:len(keys)/10+1] {
		if gone != nil {
			gone(k, m[k])
		}
		delete(m, k)
	}
}

func (t *Tracker) prune(s *source, now time.Time) int {
	cut := now.Add(-t.cfg.Window)
	i := 0
	for i < len(s.marks) && s.marks[i].at.Before(cut) {
		i++
	}
	s.marks = s.marks[i:]
	total := 0
	for _, m := range s.marks {
		total += m.n
	}
	if total == 0 {
		s.users = map[string]int{}
		s.next = t.cfg.Threshold
	}
	return total
}

func (t *Tracker) failures(remote string, now time.Time) (int, map[string]int) {
	s := t.src[remote]
	if s == nil {
		return 0, nil
	}
	n := t.prune(s, now)
	return n, copyUsers(s.users)
}

func copyUsers(m map[string]int) map[string]int {
	out := make(map[string]int, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (t *Tracker) fail(e Entry, n int) {
	key, net := t.sourceKey(e)
	s := t.src[key]
	if s == nil {
		if len(t.src) >= maxSources {
			evictOldest(t.src, func(s *source) int { return s.used }, t.closeSource)
		}
		s = &source{users: map[string]int{}, next: t.cfg.Threshold, net: net}
		t.src[key] = s
	}
	s.used = t.ops
	s.entry = e
	t.prune(s, e.Time)
	if k := len(s.marks) - 1; k >= 0 && (len(s.marks) >= maxMarks || !e.Time.Before(s.marks[k].at) && e.Time.Sub(s.marks[k].at) < time.Second) {
		s.marks[k].n += n
	} else {
		s.marks = append(s.marks, mark{e.Time, n})
	}
	s.last = e.Time
	user := e.User
	if user == "" {
		user = "(none)"
	}
	if len(user) > maxUserLength {
		user = strings.ToValidUTF8(user[:maxUserLength], "") + "…"
	}
	fe := e
	fe.User = user
	t.emit(Finding{Kind: FindFailure, Entry: fe, Failures: n})
	if _, ok := s.users[user]; ok || len(s.users) < maxUsers {
		s.users[user] += n
	}
	total := 0
	for _, m := range s.marks {
		total += m.n
	}
	if total >= s.next {
		s.next = total * 2
		s.alerted = total
		t.emit(Finding{Kind: FindBruteforce, Entry: e, Failures: total, Users: copyUsers(s.users), Since: s.marks[0].at, Net: s.net})
	}
}

// Flush emits closing counts for every source (only with FinalCounts).
func (t *Tracker) Flush() {
	for k, s := range t.src {
		t.closeSource(k, s)
	}
}

func (t *Tracker) closeSource(remote string, s *source) {
	if !t.cfg.FinalCounts || len(s.marks) == 0 {
		return
	}
	total := 0
	for _, m := range s.marks {
		total += m.n
	}
	if total < t.cfg.Threshold || total <= s.alerted {
		return
	}
	s.alerted = total
	e := Entry{Time: s.last, Type: Failed, Remote: s.entry.Remote, Addr: s.entry.Addr}
	t.emit(Finding{Kind: FindBruteforce, Entry: e, Failures: total, Users: copyUsers(s.users), Since: s.marks[0].at, Net: s.net})
}

func (t *Tracker) gc(now time.Time) {
	for k, s := range t.src {
		if now.Sub(s.last) > t.cfg.Window {
			t.closeSource(k, s)
			delete(t.src, k)
		}
	}
	for k, c := range t.conns {
		if now.Sub(c.at) > 15*time.Minute {
			delete(t.conns, k)
		}
	}
}
