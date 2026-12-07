// Package doctor checks the host for software and settings that stop
// NetMore from doing its job: a fail2ban override that disables the netmore
// jail, a firewall that blocks outgoing alerts, bans that never reach
// containers, an auth.log nobody writes any more. It only reads; every
// finding names the file or service responsible and how to fix it.
package doctor

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/romeq/netmore/internal/config"
)

type Level int

const (
	Info Level = iota
	Warn
)

func (l Level) String() string {
	if l == Warn {
		return "WARN"
	}
	return "INFO"
}

type Finding struct {
	ID      string `json:"id"`
	Level   Level  `json:"level"`
	Area    string `json:"area"`
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
}

type doctor struct {
	cfg   *config.Config
	env   *Env
	facts *facts
	out   []Finding
}

func (d *doctor) add(level Level, id, msg, fix string) {
	area, _, _ := strings.Cut(id, ".")
	d.out = append(d.out, Finding{ID: id, Level: level, Area: area, Message: msg, Fix: strings.TrimRight(fix, "\n")})
}

func (d *doctor) warn(id, msg, fix string) { d.add(Warn, id, msg, fix) }
func (d *doctor) info(id, msg, fix string) { d.add(Info, id, msg, fix) }

// Run performs every check and returns the findings, warnings first.
func Run(ctx context.Context, cfg *config.Config, env *Env) []Finding {
	d := &doctor{cfg: cfg, env: env}
	d.facts = gatherFacts(ctx, env)
	host := []func(context.Context){d.checkSSH, d.checkFail2ban, d.checkLogrotate, d.checkShippers, d.checkSystemd, d.checkUpgrade, d.checkConfigFiles, d.checkWeb}
	if env.InContainer {
		d.info("env.container", "Running in a container: checks of the host's fail2ban, sshd, systemd, logrotate and log shippers are skipped.",
			"Run `netmore doctor` on the host as well if NetMore's binary is installed there.")
		host = []func(context.Context){d.checkSSHSources}
	}
	for _, c := range append([]func(context.Context){d.checkCapture, d.checkCrowdSec, d.checkBanCommand, d.checkNotify}, host...) {
		if ctx.Err() != nil {
			break
		}
		c(ctx)
	}
	sort.SliceStable(d.out, func(i, j int) bool {
		a, b := d.out[i], d.out[j]
		if a.Level != b.Level {
			return a.Level > b.Level
		}
		if a.Area != b.Area {
			return a.Area < b.Area
		}
		return a.ID < b.ID
	})
	return d.out
}

// Warnings returns only the Warn findings.
func Warnings(fs []Finding) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Level == Warn {
			out = append(out, f)
		}
	}
	return out
}

// Format prints findings for a terminal.
func Format(w io.Writer, fs []Finding) {
	if len(fs) == 0 {
		fmt.Fprintln(w, "no problems found")
		return
	}
	for i, f := range fs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%-4s  %-9s  %s  [%s]\n", f.Level, f.Area, f.Message, f.ID)
		if f.Fix != "" {
			for j, line := range strings.Split(f.Fix, "\n") {
				prefix := "      fix: "
				if j > 0 {
					prefix = "           "
				}
				fmt.Fprintln(w, strings.TrimRight(prefix+line, " "))
			}
		}
	}
}
