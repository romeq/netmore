package event

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

func ParseSeverity(v string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(v, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want info, low, medium, high or critical)", v)
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

type Kind string

const (
	ScanAlert     Kind = "scan_alert"
	ScanReport    Kind = "scan_report"
	SSHLogin      Kind = "ssh_login"
	SSHBruteforce Kind = "ssh_bruteforce"
	SSHProbe      Kind = "ssh_probe"
	SSHLogout     Kind = "ssh_logout"
	Ban           Kind = "ban"
	Test          Kind = "test"
	// SetupWarning: other software or settings stop NetMore from working
	// (found by `netmore doctor` checks while running).
	SetupWarning Kind = "setup_warning"
	// ScanReturn: an address that scanned the host came back and tried
	// something (stored once per watch).
	ScanReturn Kind = "scan_return"
	// ScanVerdict: what a scanner did after its scan, sent once it went
	// quiet and then at a fixed interval for anything new.
	ScanVerdict Kind = "scan_verdict"
	// ScanFollowup: stored-only record of a scanner's later connections.
	ScanFollowup Kind = "scan_followup"
	// SSHFailures: stored-only roll-up of failed SSH logins from one address.
	SSHFailures Kind = "ssh_failures"
)

var Kinds = []Kind{ScanAlert, ScanReport, SSHLogin, SSHBruteforce, SSHProbe, SSHLogout, Ban, Test, SetupWarning, ScanReturn, ScanVerdict, ScanFollowup, SSHFailures}

type Origin struct {
	IP          string   `json:"ip"`
	ReverseDNS  []string `json:"reverse_dns,omitempty"`
	Country     string   `json:"country,omitempty"`
	CountryCode string   `json:"country_code,omitempty"`
	City        string   `json:"city,omitempty"`
	ASN         uint     `json:"asn,omitempty"`
	ASOrg       string   `json:"as_org,omitempty"`
	Network     string   `json:"network,omitempty"`
	Hops        int      `json:"hops,omitempty"`
	OSGuess     string   `json:"os_guess,omitempty"`
	MAC         string   `json:"mac,omitempty"`
	// Indexer names the known internet indexer (Shodan, Censys, …) the
	// address belongs to, when confirmed.
	Indexer string `json:"indexer,omitempty"`
}

func (o *Origin) String() string {
	if o == nil {
		return ""
	}
	parts := []string{o.IP}
	if len(o.ReverseDNS) > 0 {
		parts[0] += " (" + o.ReverseDNS[0] + ")"
	}
	loc := strings.TrimSpace(strings.Trim(o.City+", "+o.Country, ", "))
	if loc != "" {
		parts = append(parts, loc)
	}
	if o.ASN != 0 {
		parts = append(parts, fmt.Sprintf("AS%d %s", o.ASN, o.ASOrg))
	}
	if o.Network != "" {
		parts = append(parts, o.Network)
	}
	if o.Hops > 0 {
		parts = append(parts, fmt.Sprintf("~%d hops away", o.Hops))
	}
	if o.OSGuess != "" {
		parts = append(parts, o.OSGuess)
	}
	if o.MAC != "" {
		parts = append(parts, "MAC "+o.MAC)
	}
	if o.Indexer != "" {
		parts = append(parts, "known indexer ("+o.Indexer+")")
	}
	return strings.Join(parts, " | ")
}

type Event struct {
	ID       string          `json:"id"`
	Time     time.Time       `json:"time"`
	Kind     Kind            `json:"kind"`
	Severity Severity        `json:"severity"`
	Host     string          `json:"host"`
	Source   string          `json:"source,omitempty"`
	Title    string          `json:"title"`
	Summary  string          `json:"summary"`
	Details  string          `json:"details,omitempty"`
	Origin   *Origin         `json:"origin,omitempty"`
	Actions  []string        `json:"actions,omitempty"`
	Scan     *scan.Report    `json:"scan,omitempty"`
	SSH      *sshmon.Finding `json:"ssh,omitempty"`
	Followup *Followup       `json:"followup,omitempty"`
	Ban      *BanOutcome     `json:"ban,omitempty"`
	Past     []Past          `json:"past,omitempty"`
	Scanned  *ScanSeen       `json:"scanned,omitempty"`
}

// Began is when what the event reports started.
func (e *Event) Began() time.Time {
	switch {
	case e.Scan != nil && !e.Scan.Start.IsZero():
		return e.Scan.Start
	case e.SSH != nil && !e.SSH.Since.IsZero():
		return e.SSH.Since
	case e.Kind == ScanReturn && e.Followup != nil:
		for _, x := range e.Followup.Entries {
			if x.Kind != EntryScan && x.Kind != EntryBan {
				return x.First
			}
		}
	}
	return e.Time
}

// Store appends events as JSON lines. It is safe for concurrent use.
type Store struct {
	mu sync.Mutex
	f  *os.File
}

func OpenStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	return &Store{f: f}, nil
}

func (s *Store) Append(e *Event) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.f.Write(append(b, '\n'))
	return err
}

func (s *Store) Close() error { return s.f.Close() }

// ReadAll calls fn for every stored event at or after since.
func ReadAll(path string, since time.Time, fn func(*Event)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if !e.Time.Before(since) {
			fn(&e)
		}
	}
	return sc.Err()
}

// ReadAllRotated is ReadAll over the most recent rotated file (path + ".1",
// left uncompressed by logrotate's delaycompress) and then path itself.
func ReadAllRotated(path string, since time.Time, fn func(*Event)) error {
	if err := ReadAll(path+".1", since, fn); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return ReadAll(path, since, fn)
}
