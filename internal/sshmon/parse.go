package sshmon

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Type string

const (
	Accepted     Type = "accepted"
	Failed       Type = "failed"
	InvalidUser  Type = "invalid_user"
	PreauthClose Type = "preauth_close"
	MaxAuth      Type = "max_auth"
	NoIdent      Type = "no_ident"
	BadBanner    Type = "bad_banner"
	Negotiation  Type = "negotiation_failed"
	NotAllowed   Type = "not_allowed"
	Timeout      Type = "timeout"
	Logout       Type = "logout"
	Connect      Type = "connect"
)

type Entry struct {
	Time    time.Time  `json:"time"`
	Host    string     `json:"host,omitempty"`
	PID     int        `json:"pid,omitempty"`
	Type    Type       `json:"type"`
	User    string     `json:"user,omitempty"`
	Invalid bool       `json:"invalid_user,omitempty"`
	Addr    netip.Addr `json:"addr"`
	Remote  string     `json:"remote"`
	Port    int        `json:"port,omitempty"`
	Method  string     `json:"method,omitempty"`
	Key     string     `json:"key,omitempty"`
	Detail  string     `json:"detail,omitempty"`
	Repeat  int        `json:"repeat,omitempty"`
	Raw     string     `json:"-"`
}

var (
	reSyslog  = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (\S+) (?:[a-z0-9]+\.[a-z]+ )?(sshd(?:-session|-auth)?)\[(\d+)\]: (.*)$`)
	reRFC3339 = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) (\S+) (?:[a-z0-9]+\.[a-z]+ )?(sshd(?:-session|-auth)?)\[(\d+)\]: (.*)$`)
	reStamp   = regexp.MustCompile(`^(?:[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}|\d{4}-\d{2}-\d{2}T)`)
	reRepeat  = regexp.MustCompile(`^message repeated (\d+) times: \[ ?(.*?)\]$`)
)

type rule struct {
	re *regexp.Regexp
	fn func(m []string, e *Entry)
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// maxRepeat bounds a syslog "message repeated N times" count, which a local
// user can forge with logger(1), so failure totals cannot overflow.
const maxRepeat = 1 << 16

// The client chooses the user name, and sshd logs it with spaces intact, so a
// name like "x from 203.0.113.50 port 22" puts a second address in the line.
// Captures before an address are greedy: the address sshd appended last is
// the one parsed.
var rules = []rule{
	{regexp.MustCompile(`^Accepted (\S+) for (.*?) from (\S+) port (\d+)(?: ssh2)?(?:: (.*))?$`), func(m []string, e *Entry) {
		e.Type, e.Method, e.User, e.Remote, e.Port, e.Key = Accepted, m[1], m[2], m[3], atoi(m[4]), m[5]
	}},
	{regexp.MustCompile(`^Failed (\S+) for invalid user (.*) from (\S+) port (\d+)`), func(m []string, e *Entry) {
		e.Type, e.Method, e.User, e.Invalid, e.Remote, e.Port = Failed, m[1], m[2], true, m[3], atoi(m[4])
	}},
	{regexp.MustCompile(`^Failed (\S+) for (.*) from (\S+) port (\d+)`), func(m []string, e *Entry) {
		e.Type, e.Method, e.User, e.Remote, e.Port = Failed, m[1], m[2], m[3], atoi(m[4])
	}},
	{regexp.MustCompile(`^Invalid user (.*) from (\S+)(?: port (\d+))?$`), func(m []string, e *Entry) {
		e.Type, e.User, e.Invalid, e.Remote, e.Port = InvalidUser, m[1], true, m[2], atoi(m[3])
	}},
	{regexp.MustCompile(`^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(.*) from (\S+) port (\d+)`), func(m []string, e *Entry) {
		e.Type, e.Invalid, e.User, e.Remote, e.Port = MaxAuth, m[1] != "", m[2], m[3], atoi(m[4])
	}},
	{regexp.MustCompile(`^(?:Connection closed|Disconnected|Connection reset) by (invalid|authenticating) user (.*) (\S+) port (\d+)`), func(m []string, e *Entry) {
		e.Type, e.Invalid, e.User, e.Remote, e.Port = PreauthClose, m[1] == "invalid", m[2], m[3], atoi(m[4])
	}},
	{regexp.MustCompile(`^(?:Connection closed|Connection reset) by (\S+) port (\d+) \[preauth\]$`), func(m []string, e *Entry) {
		e.Type, e.Remote, e.Port = PreauthClose, m[1], atoi(m[2])
	}},
	{regexp.MustCompile(`^Received disconnect from (\S+) port (\d+):\s*(.*?) \[preauth\]$`), func(m []string, e *Entry) {
		e.Type, e.Remote, e.Port, e.Detail = PreauthClose, m[1], atoi(m[2]), m[3]
	}},
	{regexp.MustCompile(`^Disconnected from user (.*) (\S+) port (\d+)$`), func(m []string, e *Entry) {
		e.Type, e.User, e.Remote, e.Port = Logout, m[1], m[2], atoi(m[3])
	}},
	{regexp.MustCompile(`^Did not receive identification string from (\S+)(?: port (\d+))?`), func(m []string, e *Entry) {
		e.Type, e.Remote, e.Port = NoIdent, m[1], atoi(m[2])
	}},
	{regexp.MustCompile(`^banner exchange: Connection from (\S+) port (\d+): (.*)$`), func(m []string, e *Entry) {
		e.Type, e.Remote, e.Port, e.Detail = BadBanner, m[1], atoi(m[2]), m[3]
	}},
	{regexp.MustCompile(`^Bad protocol version identification '(.*)' from (\S+)(?: port (\d+))?`), func(m []string, e *Entry) {
		e.Type, e.Detail, e.Remote, e.Port = BadBanner, m[1], m[2], atoi(m[3])
	}},
	{regexp.MustCompile(`^Protocol major versions differ for (\S+) port (\d+): (.*)$`), func(m []string, e *Entry) {
		e.Type, e.Remote, e.Port, e.Detail = BadBanner, m[1], atoi(m[2]), m[3]
	}},
	{regexp.MustCompile(`^Unable to negotiate with (\S+) port (\d+): (.*?)(?: \[preauth\])?$`), func(m []string, e *Entry) {
		e.Type, e.Remote, e.Port, e.Detail = Negotiation, m[1], atoi(m[2]), m[3]
	}},
	{regexp.MustCompile(`^User (.*) from (\S+) not allowed because (.*)$`), func(m []string, e *Entry) {
		e.Type, e.User, e.Remote, e.Detail = NotAllowed, m[1], m[2], m[3]
	}},
	{regexp.MustCompile(`^ROOT LOGIN REFUSED FROM (\S+)(?: port (\d+))?`), func(m []string, e *Entry) {
		e.Type, e.User, e.Remote, e.Port, e.Detail = NotAllowed, "root", m[1], atoi(m[2]), "PermitRootLogin"
	}},
	{regexp.MustCompile(`^Timeout before authentication for (\S+) port (\d+)`), func(m []string, e *Entry) {
		e.Type, e.Remote, e.Port = Timeout, m[1], atoi(m[2])
	}},
	{regexp.MustCompile(`^Connection from (\S+) port (\d+) on \S+ port \d+`), func(m []string, e *Entry) {
		e.Type, e.Remote, e.Port = Connect, m[1], atoi(m[2])
	}},
}

// ParseMessage parses the message part of an sshd log line (what journald
// stores in MESSAGE).
func ParseMessage(msg string) (Entry, bool) {
	e := Entry{Raw: msg, Repeat: 1}
	if m := reRepeat.FindStringSubmatch(msg); m != nil {
		e.Repeat = min(max(atoi(m[1]), 1), maxRepeat)
		msg = m[2]
	}
	msg = strings.TrimSpace(msg)
	for _, r := range rules {
		if m := r.re.FindStringSubmatch(msg); m != nil {
			r.fn(m, &e)
			e.User, e.Remote, e.Method, e.Key, e.Detail = safe(e.User), safe(e.Remote), safe(e.Method), safe(e.Key), safe(e.Detail)
			e.Addr, _ = netip.ParseAddr(strings.Trim(e.Remote, "[]"))
			// sshd logs link-local peers with their zone (fe80::1%eth0); a
			// zoned address matches no prefix, so the allowlist and the
			// host's own addresses would never apply to it.
			e.Addr = e.Addr.Unmap().WithZone("")
			return e, true
		}
	}
	return Entry{}, false
}

// safe replaces control characters, bidirectional overrides and invalid
// UTF-8 in client-chosen text (user names, disconnect messages), which ends
// up in terminals (`netmore show`) and notifications.
func safe(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, unsafeRune) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unsafeRune(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}

// ParseLine parses a full syslog line from auth.log / secure. now supplies
// the year for classic syslog timestamps, which omit it. Lines without any
// syslog prefix (sshd -E <file>) are parsed as bare messages stamped now.
func ParseLine(line string, now time.Time) (Entry, bool) {
	line = strings.TrimRight(line, "\r\n")
	var ts time.Time
	var host, pid, msg string
	if m := reRFC3339.FindStringSubmatch(line); m != nil {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700", "2006-01-02T15:04:05.999999999"} {
			if t, err := time.Parse(layout, m[1]); err == nil {
				ts = t
				break
			}
		}
		host, pid, msg = m[2], m[4], m[5]
	} else if m := reSyslog.FindStringSubmatch(line); m != nil {
		t, err := time.ParseInLocation("Jan _2 15:04:05 2006", strings.Join(strings.Fields(m[1]), " ")+" "+strconv.Itoa(now.Year()), time.Local)
		if err == nil {
			if t.After(now.Add(48 * time.Hour)) {
				t = t.AddDate(-1, 0, 0)
			}
			ts = t
		}
		host, pid, msg = m[2], m[4], m[5]
	} else if reStamp.MatchString(line) {
		return Entry{}, false
	} else {
		msg = line
	}
	e, ok := ParseMessage(msg)
	if !ok {
		return Entry{}, false
	}
	if ts.IsZero() {
		ts = now
	}
	e.Time, e.Host, e.PID, e.Raw = ts, host, atoi(pid), line
	return e, true
}
