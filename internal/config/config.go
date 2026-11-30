package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/romeq/netmore/internal/crowdsec"
	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/jail"
	"github.com/romeq/netmore/internal/notify"
)

type Config struct {
	Hostname       string   `yaml:"hostname"`
	Interfaces     []string `yaml:"interfaces"`
	LocalAddresses []string `yaml:"local_addresses"`
	Allowlist      []string `yaml:"allowlist"`
	// IPv6Prefix groups IPv6 sources: the addresses of one prefix this long
	// count as one source and are banned together (128: each on its own).
	IPv6Prefix int             `yaml:"ipv6_prefix"`
	Capture    Capture         `yaml:"capture"`
	Detection  Detection       `yaml:"detection"`
	SSH        SSH             `yaml:"ssh"`
	Origin     Origin          `yaml:"origin"`
	Store      Store           `yaml:"store"`
	Notify     Notify          `yaml:"notify"`
	Ban        Ban             `yaml:"ban"`
	Fail2ban   Fail2ban        `yaml:"fail2ban"`
	CrowdSec   crowdsec.Config `yaml:"crowdsec"`
	Doctor     Doctor          `yaml:"doctor"`
	Followup   Followup        `yaml:"followup"`
	Log        Log             `yaml:"log"`
}

// Followup watches every address that scanned the host for Window after its
// latest activity, alerts once when it comes back to try something, and
// sends verdict notifications: the first once it has 2 or more entries and
// has been quiet for Quiet (at the latest MaxWait after its second entry),
// then every UpdateInterval when there is something new. New records are
// stored every Interval, whether or not they are sent.
type Followup struct {
	Enabled  bool          `yaml:"enabled"`
	Window   time.Duration `yaml:"window"`
	Quiet    time.Duration `yaml:"quiet"`
	Interval time.Duration `yaml:"interval"`
	// UpdateInterval is its own key because installed configs carry
	// interval: 10m, which used to set it.
	UpdateInterval time.Duration    `yaml:"update_interval"`
	MaxWait        time.Duration    `yaml:"max_wait"`
	MaxWatched     int              `yaml:"max_watched"`
	Indexers       FollowupIndexers `yaml:"indexers"`
}

// FollowupIndexers adds to the built-in list of known internet indexers.
type FollowupIndexers struct {
	ReverseDNS []string `yaml:"reverse_dns"`
	ASN        []uint   `yaml:"asn"`
}

// Ban decides which events block their source, and for how long when the
// backend does not have its own ban time (CrowdSec, command). The backends
// are fail2ban, crowdsec and command.
type Ban struct {
	MinSeverity string   `yaml:"min_severity"`
	On          []string `yaml:"on"`
	// RequireHandshake bans a scanner only once it completed a TCP
	// handshake with this host; any other probe can carry a forged source.
	RequireHandshake bool          `yaml:"require_handshake"`
	Recheck          time.Duration `yaml:"recheck"`
	Duration         time.Duration `yaml:"duration"`
	Command          []string      `yaml:"command"`
	CommandTimeout   time.Duration `yaml:"command_timeout"`
}

// Doctor checks the host for software and settings that stop NetMore from
// working, at startup and every Interval.
type Doctor struct {
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
	Notify   bool          `yaml:"notify"`
}

type Capture struct {
	Enabled     bool   `yaml:"enabled"`
	Snaplen     int    `yaml:"snaplen"`
	Promiscuous bool   `yaml:"promiscuous"`
	BPF         string `yaml:"bpf"`
	BufferMB    int    `yaml:"buffer_mb"`
}

type Detection struct {
	MinPorts          int           `yaml:"min_ports"`
	MinPortsSignature int           `yaml:"min_ports_signature"`
	SessionIdle       time.Duration `yaml:"session_idle"`
	SessionMax        time.Duration `yaml:"session_max"`
	SlowScanWindow    time.Duration `yaml:"slow_scan_window"`
}

type SSH struct {
	Enabled             bool          `yaml:"enabled"`
	Source              string        `yaml:"source"`
	Files               []string      `yaml:"files"`
	Journalctl          string        `yaml:"journalctl"`
	FromStart           bool          `yaml:"from_start"`
	BruteforceThreshold int           `yaml:"bruteforce_threshold"`
	BruteforceWindow    time.Duration `yaml:"bruteforce_window"`
	NotifyLogins        bool          `yaml:"notify_logins"`
}

type Origin struct {
	ReverseDNS bool   `yaml:"reverse_dns"`
	CityDB     string `yaml:"geoip_city_db"`
	ASNDB      string `yaml:"geoip_asn_db"`
}

type Store struct {
	Path string `yaml:"path"`
}

type Notify struct {
	MinSeverity  string                `yaml:"min_severity"`
	Cooldown     time.Duration         `yaml:"cooldown"`
	ScanProgress bool                  `yaml:"scan_progress"`
	Compact      bool                  `yaml:"compact"`
	Targets      []notify.TargetConfig `yaml:"targets"`
}

type Fail2ban struct {
	jail.Config `yaml:",inline"`
	// Deprecated: use ban.min_severity; read when it is unset.
	MinSeverity string `yaml:"min_severity"`
	// Deprecated: use ban.on; read when it is unset.
	On []string `yaml:"on"`
}

// BanEnabled reports whether any ban backend is configured.
func (c *Config) BanEnabled() bool {
	return c.Fail2ban.Enabled || c.CrowdSec.Enabled || len(c.Ban.Command) > 0
}

type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

func Default() *Config {
	return &Config{
		Capture: Capture{Enabled: true, Snaplen: 1024, BPF: "ip or ip6", BufferMB: 8},
		Detection: Detection{
			MinPorts:          10,
			MinPortsSignature: 3,
			SessionIdle:       90 * time.Second,
			SessionMax:        time.Hour,
			SlowScanWindow:    6 * time.Hour,
		},
		SSH: SSH{
			Enabled:             true,
			Source:              "auto",
			Files:               []string{"/var/log/auth.log", "/var/log/secure"},
			BruteforceThreshold: 5,
			BruteforceWindow:    10 * time.Minute,
			NotifyLogins:        true,
		},
		Origin: Origin{ReverseDNS: true},
		Followup: Followup{
			Enabled:        true,
			Window:         168 * time.Hour,
			Quiet:          10 * time.Minute,
			Interval:       10 * time.Minute,
			UpdateInterval: 24 * time.Hour,
			MaxWait:        time.Hour,
			MaxWatched:     50000,
		},
		IPv6Prefix: 64,
		Store:      Store{Path: "/var/lib/netmore/events.jsonl"},
		Notify:     Notify{MinSeverity: "medium", Cooldown: 10 * time.Minute, ScanProgress: true},
		Ban:        Ban{RequireHandshake: true, Duration: 24 * time.Hour, CommandTimeout: 15 * time.Second},
		Fail2ban:   Fail2ban{Config: jail.Config{Mode: "client", Jail: "netmore", Client: "fail2ban-client", LogPath: "/var/log/netmore/bans.log"}},
		CrowdSec:   crowdsec.Config{URL: "http://127.0.0.1:8080"},
		Doctor:     Doctor{Enabled: true, Interval: time.Hour, Notify: true},
		Log:        Log{Level: "info", Format: "text"},
	}
}

// Load reads path over the defaults. A missing file is an error only when
// required is true.
func Load(path string, required bool) (*Config, error) {
	c := Default()
	if path != "" {
		b, err := os.ReadFile(path)
		switch {
		case err == nil:
			var doc yaml.Node
			if err := yaml.NewDecoder(bytes.NewReader(b)).Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			if len(doc.Content) > 0 {
				if err := decodeStrict(&doc, c); err != nil {
					return nil, fmt.Errorf("%s: %w", path, err)
				}
			}
		case errors.Is(err, os.ErrNotExist) && !required:
		default:
			return nil, err
		}
	}
	if len(c.Notify.Targets) == 0 {
		if topic := os.Getenv("NETMORE_NTFY_TOPIC"); topic != "" {
			c.Notify.Targets = []notify.TargetConfig{{Type: "ntfy", URL: os.Getenv("NETMORE_NTFY_URL"), Topic: topic, Token: os.Getenv("NETMORE_NTFY_TOKEN")}}
		}
	}
	if c.Hostname == "" {
		c.Hostname, _ = os.Hostname()
	}
	c.resolveBan()
	return c, c.Validate()
}

// resolveBan fills ban.* from the deprecated fail2ban.* keys, then from the
// defaults.
func (c *Config) resolveBan() {
	if c.Ban.MinSeverity == "" {
		c.Ban.MinSeverity = c.Fail2ban.MinSeverity
	}
	if c.Ban.MinSeverity == "" {
		c.Ban.MinSeverity = "medium"
	}
	if c.Ban.On == nil {
		c.Ban.On = c.Fail2ban.On
	}
	if c.Ban.On == nil {
		c.Ban.On = []string{string(event.ScanReport), string(event.SSHBruteforce)}
	}
	if c.Ban.Recheck <= 0 {
		c.Ban.Recheck = c.Fail2ban.Recheck //nolint:staticcheck // still read for configs written before ban.recheck
	}
	if c.Ban.Recheck <= 0 {
		c.Ban.Recheck = 10 * time.Minute
	}
}

func (c *Config) Validate() error {
	var errs []error
	if _, err := ParsePrefixes(c.Allowlist); err != nil {
		errs = append(errs, fmt.Errorf("allowlist: %w", err))
	}
	if _, err := ParsePrefixes(c.LocalAddresses); err != nil {
		errs = append(errs, fmt.Errorf("local_addresses: %w", err))
	}
	if c.IPv6Prefix < 32 || c.IPv6Prefix > 128 {
		errs = append(errs, errors.New("ipv6_prefix must be between 32 and 128"))
	}
	if _, err := event.ParseSeverity(c.Notify.MinSeverity); err != nil {
		errs = append(errs, fmt.Errorf("notify.min_severity: %w", err))
	}
	if c.Ban.MinSeverity == "" {
		c.resolveBan()
	}
	if _, err := event.ParseSeverity(c.Ban.MinSeverity); err != nil {
		errs = append(errs, fmt.Errorf("ban.min_severity: %w", err))
	}
	for _, k := range c.Ban.On {
		if !validKind(k) {
			errs = append(errs, fmt.Errorf("ban.on: unknown event kind %q", k))
		}
	}
	switch c.Fail2ban.Mode {
	case "client", "log", "both":
	default:
		errs = append(errs, fmt.Errorf("fail2ban.mode %q: want client, log or both", c.Fail2ban.Mode))
	}
	if c.CrowdSec.Enabled {
		if _, err := crowdsec.New(c.CrowdSec, ""); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Doctor.Enabled && c.Doctor.Interval > 0 && c.Doctor.Interval < time.Minute {
		errs = append(errs, errors.New("doctor.interval must be at least 1m"))
	}
	for i, t := range c.Notify.Targets {
		if _, err := notify.Build(t, event.Info, c.Notify.Compact); err != nil {
			errs = append(errs, fmt.Errorf("notify.targets[%d]: %w", i, err))
		}
		for _, k := range t.Kinds {
			if !validKind(k) {
				errs = append(errs, fmt.Errorf("notify.targets[%d].kinds: unknown event kind %q", i, k))
			}
		}
	}
	switch c.SSH.Source {
	case "auto", "file", "journald":
	default:
		errs = append(errs, fmt.Errorf("ssh.source %q: want auto, file or journald", c.SSH.Source))
	}
	if c.Capture.Snaplen < 128 {
		errs = append(errs, errors.New("capture.snaplen must be at least 128"))
	}
	if c.Detection.MinPorts < 2 {
		errs = append(errs, errors.New("detection.min_ports must be at least 2"))
	}
	if f := c.Followup; f.Enabled {
		for _, d := range []struct {
			key string
			v   time.Duration
		}{{"followup.quiet", f.Quiet}, {"followup.interval", f.Interval}, {"followup.update_interval", f.UpdateInterval}, {"followup.max_wait", f.MaxWait}} {
			if d.v <= 0 {
				errs = append(errs, fmt.Errorf("%s must be greater than 0", d.key))
			}
		}
		if f.Window < f.Quiet {
			errs = append(errs, errors.New("followup.window must be at least followup.quiet"))
		}
		if f.MaxWatched < 1 {
			errs = append(errs, errors.New("followup.max_watched must be at least 1"))
		}
	}
	return errors.Join(errs...)
}

func validKind(k string) bool {
	for _, v := range event.Kinds {
		if string(v) == k {
			return true
		}
	}
	return false
}

// ParsePrefixes accepts single addresses and CIDR prefixes.
func ParsePrefixes(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

func (c *Config) Severity(s string) event.Severity {
	v, _ := event.ParseSeverity(s)
	return v
}
