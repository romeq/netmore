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
)

type Config struct {
	Enabled bool   `yaml:"enabled"`
	Mode    string `yaml:"mode"`
	Jail    string `yaml:"jail"`
	Client  string `yaml:"client"`
	LogPath string `yaml:"log_path"`
	// Recheck suppresses repeated ban calls for the same address.
	Recheck time.Duration `yaml:"recheck"`
}

// Jail bans addresses through fail2ban, either immediately with
// `fail2ban-client set <jail> banip <ip>` ("client"), by appending a line to
// a log that the shipped netmore jail watches ("log"), or both.
type Jail struct {
	cfg    Config
	run    func(ctx context.Context, name string, args ...string) ([]byte, error)
	mu     sync.Mutex
	logf   *os.File
	banned map[netip.Addr]time.Time
	pid    int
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
	if cfg.Recheck <= 0 {
		cfg.Recheck = 10 * time.Minute
	}
	switch cfg.Mode {
	case "client", "log", "both":
	default:
		return nil, fmt.Errorf("fail2ban mode %q: want client, log or both", cfg.Mode)
	}
	j := &Jail{cfg: cfg, banned: map[netip.Addr]time.Time{}, pid: os.Getpid(), run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).CombinedOutput()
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

func (j *Jail) Name() string { return j.cfg.Jail }

func (j *Jail) Close() {
	if j.logf != nil {
		j.logf.Close()
	}
}

func clean(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ", `"`, "'").Replace(s)
}

// Ban asks fail2ban to ban ip. It returns false without error when ip was
// already handled within the recheck interval.
func (j *Jail) Ban(ctx context.Context, ip netip.Addr, kind, reason string) (bool, error) {
	j.mu.Lock()
	if t, ok := j.banned[ip]; ok && time.Since(t) < j.cfg.Recheck {
		j.mu.Unlock()
		return false, nil
	}
	j.banned[ip] = time.Now()
	if len(j.banned) > 50000 {
		for k, t := range j.banned {
			if time.Since(t) > j.cfg.Recheck {
				delete(j.banned, k)
			}
		}
	}
	j.mu.Unlock()

	var errs []string
	if j.logf != nil {
		line := fmt.Sprintf("%s netmore[%d]: BAN %s kind=%s reason=\"%s\"\n", time.Now().Format("2006-01-02 15:04:05"), j.pid, ip, kind, clean(reason))
		j.mu.Lock()
		_, err := j.logf.WriteString(line)
		j.mu.Unlock()
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	if j.cfg.Mode != "log" {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		out, err := j.run(ctx, j.cfg.Client, "set", j.cfg.Jail, "banip", ip.String())
		cancel()
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v: %s", j.cfg.Client, err, strings.TrimSpace(string(out))))
		}
	}
	if len(errs) > 0 {
		j.mu.Lock()
		delete(j.banned, ip)
		j.mu.Unlock()
		return false, fmt.Errorf("ban %s: %s", ip, strings.Join(errs, "; "))
	}
	return true, nil
}
