package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/config"
	"github.com/romeq/netmore/internal/doctor"
	"github.com/romeq/netmore/internal/event"
)

func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	cfgPath := configFlag(fs)
	asJSON := fs.Bool("json", false, "print findings as JSON")
	fs.Parse(args)
	cfg, err := loadConfig(fs, *cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	fds := doctor.Run(ctx, cfg, doctor.HostEnv())
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if fds == nil {
			fds = []doctor.Finding{}
		}
		if err := enc.Encode(fds); err != nil {
			return err
		}
	} else {
		doctor.Format(os.Stdout, fds)
	}
	if n := len(doctor.Warnings(fds)); n > 0 {
		return fmt.Errorf("%d problem(s) found", n)
	}
	return nil
}

// Findings whose cause is often transient (a network blip) must be seen in
// two consecutive runs before they are notified.
var flaky = map[string]bool{"notify.unreachable": true, "crowdsec.login": true}

// renotify is how long a notified finding stays quiet while it persists.
const renotify = 7 * 24 * time.Hour

// doctorState remembers which findings were notified, so an unchanged
// problem is not sent again on every check or restart.
type doctorState struct {
	path     string
	Notified map[string]time.Time `json:"notified"`
	Seen     map[string]int       `json:"seen"` // consecutive runs a flaky finding was present
}

func findingKey(f doctor.Finding) string {
	h := sha256.Sum256([]byte(f.Message))
	return f.ID + ":" + hex.EncodeToString(h[:6])
}

func loadDoctorState(path string) *doctorState {
	s := &doctorState{path: path, Notified: map[string]time.Time{}, Seen: map[string]int{}}
	if path == "" {
		return s
	}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, s)
		if s.Notified == nil {
			s.Notified = map[string]time.Time{}
		}
		if s.Seen == nil {
			s.Seen = map[string]int{}
		}
	}
	return s
}

func (s *doctorState) save() error {
	if s.path == "" {
		return nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	// A new file, not a fixed name: whoever owns the directory (the netmore
	// user, when root runs the service by hand in an unprivileged install)
	// could leave a symlink at a fixed name for root to write through.
	f, err := os.CreateTemp(filepath.Dir(s.path), ".doctor-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0o640)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), s.path)
}

// due returns the warnings to notify now and updates the state.
func (s *doctorState) due(warnings []doctor.Finding, now time.Time) []doctor.Finding {
	present := map[string]bool{}
	var out []doctor.Finding
	for _, f := range warnings {
		k := findingKey(f)
		present[k] = true
		if flaky[f.ID] {
			s.Seen[k]++
			if s.Seen[k] < 2 {
				continue
			}
		}
		if t, ok := s.Notified[k]; ok && now.Sub(t) < renotify {
			continue
		}
		s.Notified[k] = now
		out = append(out, f)
	}
	for k := range s.Seen {
		if !present[k] {
			delete(s.Seen, k)
		}
	}
	// Forget resolved findings after the quiet period, so a problem that
	// comes back much later is reported again.
	for k, t := range s.Notified {
		if !present[k] && now.Sub(t) >= renotify {
			delete(s.Notified, k)
		}
	}
	return out
}

func doctorEvent(host string, fs []doctor.Finding, now time.Time) *event.Event {
	var msgs, fixes []string
	for _, f := range fs {
		msgs = append(msgs, "- "+f.Message)
		if f.Fix != "" {
			fixes = append(fixes, "["+f.ID+"]\n"+f.Fix)
		}
	}
	return &event.Event{
		Time: now, Kind: event.SetupWarning, Severity: event.Medium, Host: host,
		Title:   fmt.Sprintf("NetMore: %d problem(s) with other software on %s", len(fs), host),
		Summary: strings.Join(msgs, "\n"),
		Details: strings.Join(fixes, "\n\n"),
	}
}

// runDoctor checks the host now and every interval, logs warnings and
// notifies new ones through notice.
func runDoctor(ctx context.Context, cfg *config.Config, log *slog.Logger, notice func(*event.Event)) {
	if !cfg.Doctor.Enabled {
		return
	}
	statePath := ""
	if cfg.Store.Path != "" {
		statePath = filepath.Join(filepath.Dir(cfg.Store.Path), "doctor.json")
	}
	state := loadDoctorState(statePath)
	interval := cfg.Doctor.Interval
	if interval <= 0 {
		interval = time.Hour
	}
	for {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		fds := doctor.Run(rctx, cfg, doctor.HostEnv())
		cancel()
		if ctx.Err() != nil {
			return
		}
		for _, f := range fds {
			lvl := slog.LevelDebug
			if f.Level == doctor.Warn {
				lvl = slog.LevelWarn
			}
			log.Log(ctx, lvl, f.Message, "check", f.ID, "fix", f.Fix)
		}
		if due := state.due(doctor.Warnings(fds), time.Now()); len(due) > 0 && cfg.Doctor.Notify {
			notice(doctorEvent(cfg.Hostname, due, time.Now()))
		}
		if err := state.save(); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Debug("doctor state", "err", err)
		}
		if !sleepCtxOK(ctx, interval) {
			return
		}
	}
}

func sleepCtxOK(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
