package jail

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/romeq/netmore/internal/ban"
)

type Config struct {
	Enabled bool   `yaml:"enabled"`
	Mode    string `yaml:"mode"`
	Jail    string `yaml:"jail"`
	Client  string `yaml:"client"`
	LogPath string `yaml:"log_path"`
	// Deprecated: use ban.recheck. Still read when ban.recheck is unset.
	Recheck time.Duration `yaml:"recheck"`
}

// Jail bans addresses through fail2ban, either immediately with
// `fail2ban-client set <jail> banip <ip>` ("client"), by appending a line to
// a log that the shipped netmore jail watches ("log"), or both. The jail's
// bantime decides how long a ban lasts.
type Jail struct {
	cfg  Config
	run  func(ctx context.Context, name string, args ...string) ([]byte, error)
	mu   sync.Mutex
	logf *os.File
	pid  int

	// The jail's ignoreip, read from `fail2ban-client -d`. fail2ban applies
	// it to log lines but not to `banip`, so NetMore checks it itself.
	ignoreMu   sync.Mutex
	ignore     []netip.Prefix
	ignoreAt   time.Time
	refreshing bool
}

// ignoreRefresh is how long a read of the jail's ignoreip is reused.
const ignoreRefresh = 10 * time.Minute

// RefreshIgnore reads the jail's ignoreip now (about a second: fail2ban
// parses its whole configuration). NetMore calls it at startup; later
// refreshes run in the background so bans are never delayed.
func (j *Jail) RefreshIgnore(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := j.run(ctx, j.cfg.Client, "-d")
	j.ignoreMu.Lock()
	defer j.ignoreMu.Unlock()
	j.ignoreAt, j.refreshing = time.Now(), false
	if err != nil {
		return // keep what we had: fail2ban may be restarting
	}
	j.ignore = nil
	if dj := ParseDump(out)[j.cfg.Jail]; dj != nil {
		j.ignore = parseIgnoreIP(dj.IgnoreIP)
	}
}

// ignored returns the ignoreip entry that overlaps net, which may be a
// single address.
func (j *Jail) ignored(net netip.Prefix) (netip.Prefix, bool) {
	j.ignoreMu.Lock()
	defer j.ignoreMu.Unlock()
	if time.Since(j.ignoreAt) > ignoreRefresh && !j.refreshing {
		j.refreshing = true
		go j.RefreshIgnore(context.Background())
	}
	for _, p := range j.ignore {
		if p.Overlaps(net) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// parseIgnoreIP keeps the address and CIDR entries of an ignoreip list
// (fail2ban also accepts host names, which NetMore does not resolve).
func parseIgnoreIP(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	return out
}

func New(cfg Config) (*Jail, error) {
	if cfg.Mode == "" {
		cfg.Mode = "client"
	}
	if cfg.Jail == "" {
		cfg.Jail = "netmore"
	}
	if cfg.Client == "" {
		cfg.Client = "fail2ban-client"
	}
	if cfg.LogPath == "" {
		cfg.LogPath = "/var/log/netmore/bans.log"
	}
	switch cfg.Mode {
	case "client", "log", "both":
	default:
		return nil, fmt.Errorf("fail2ban mode %q: want client, log or both", cfg.Mode)
	}
	j := &Jail{cfg: cfg, pid: os.Getpid(), run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.WaitDelay = time.Second // see ban.Command
		return cmd.CombinedOutput()
	}}
	if cfg.Mode != "client" {
		if err := os.MkdirAll(filepath.Dir(cfg.LogPath), 0o750); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(cfg.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			return nil, err
		}
		j.logf = f
	}
	return j, nil
}

func (j *Jail) Name() string { return "fail2ban jail " + j.cfg.Jail }

func (j *Jail) Close() {
	if j.logf != nil {
		j.logf.Close()
	}
}

func clean(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ", `"`, "'").Replace(s)
}

// Exempt reports whether the jail's ignoreip covers ip.
func (j *Jail) Exempt(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	if p, ok := j.ignored(netip.PrefixFrom(ip, ip.BitLen())); ok {
		return fmt.Sprintf("%s (ignoreip %s)", j.Name(), p), true
	}
	return "", false
}

// Ban asks fail2ban to ban r.IP, unless the jail's ignoreip covers it, and
// r.Net with `banip` unless ignoreip overlaps it. fail2ban's own filter
// syntax for the ban log cannot match a network on every version, so the
// log holds addresses only; and a ban action that cannot block a network
// (nftables before fail2ban 1.1) logs its failure in fail2ban's log.
func (j *Jail) Ban(ctx context.Context, r ban.Request) error {
	if why, ok := j.Exempt(r.IP); ok {
		return fmt.Errorf("%w by %s", ban.ErrIgnored, why)
	}
	var errs []string
	if j.logf != nil {
		line := fmt.Sprintf("%s netmore[%d]: BAN %s kind=%s reason=\"%s\"\n", time.Now().Format("2006-01-02 15:04:05"), j.pid, r.IP, r.Kind, clean(r.Reason))
		j.mu.Lock()
		_, err := j.logf.WriteString(line)
		j.mu.Unlock()
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	if j.cfg.Mode != "log" {
		if err := j.banip(ctx, r.IP.String()); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("ban %s: %s", r.IP, strings.Join(errs, "; "))
	}
	if !r.Net.IsValid() {
		return nil
	}
	if j.cfg.Mode == "log" {
		return fmt.Errorf("%w: fail2ban log mode bans single addresses, not %s", ban.ErrAddressOnly, r.Net)
	}
	if p, ok := j.ignored(r.Net); ok {
		return fmt.Errorf("%w: ignoreip %s is in %s", ban.ErrAddressOnly, p, r.Net)
	}
	if err := j.banip(ctx, r.Net.String()); err != nil {
		return fmt.Errorf("%w: %s: %v", ban.ErrAddressOnly, r.Net, err)
	}
	return nil
}

func (j *Jail) banip(ctx context.Context, target string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := j.run(ctx, j.cfg.Client, "set", j.cfg.Jail, "banip", target)
	if err != nil {
		return fmt.Errorf("%s: %v: %s", j.cfg.Client, err, strings.TrimSpace(string(out)))
	}
	return nil
}
