package ban

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Command bans by running a program (no shell) with placeholders
// substituted in each argument: {ip}, {net} (the source's network, an IPv6
// /64, or {ip} when it is the address alone), {family} (ipv4 or ipv6),
// {kind}, {reason}, {duration} (e.g. 24h0m0s) and {seconds}. It covers
// firewalls NetMore has no dedicated backend for, e.g.
//
//	[csf, -td, "{net}", "{seconds}", "netmore {kind}"]
type Command struct {
	argv    []string
	timeout time.Duration
}

func NewCommand(argv []string, timeout time.Duration) (*Command, error) {
	if len(argv) == 0 || argv[0] == "" {
		return nil, errors.New("ban.command: empty command")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &Command{argv: argv, timeout: timeout}, nil
}

func (c *Command) Name() string { return "ban command " + c.argv[0] }

func (c *Command) Close() {}

// Timed reports whether the command is told the ban duration.
func (c *Command) Timed() bool { return UsesDuration(c.argv) }

// UsesDuration reports whether a ban.command passes the ban duration to the
// program ({duration} or {seconds}).
func UsesDuration(argv []string) bool {
	for _, a := range argv {
		if strings.Contains(a, "{duration}") || strings.Contains(a, "{seconds}") {
			return true
		}
	}
	return false
}

func (c *Command) Args(r Request) []string {
	family := "ipv4"
	if r.IP.Unmap().Is6() {
		family = "ipv6"
	}
	net := r.IP.Unmap().String()
	if r.Net.IsValid() {
		net = r.Net.String()
	}
	rep := strings.NewReplacer(
		"{ip}", r.IP.Unmap().String(),
		"{net}", net,
		"{family}", family,
		"{kind}", r.Kind,
		"{reason}", strings.NewReplacer("\n", " ", "\r", " ").Replace(r.Reason),
		"{duration}", r.Duration.String(),
		"{seconds}", strconv.FormatInt(int64(r.Duration/time.Second), 10),
	)
	out := make([]string, len(c.argv))
	for i, a := range c.argv {
		out[i] = rep.Replace(a)
	}
	return out
}

func (c *Command) Ban(ctx context.Context, r Request) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	args := c.Args(r)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	// A child the command leaves running (a script's `… &`) keeps the output
	// pipe open, and without a bound Wait blocks on it past the timeout,
	// with the engine waiting behind it.
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil // the command exited 0; only its child kept the pipe
	}
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 200 {
			msg = msg[:200] + "…"
		}
		if msg != "" {
			return fmt.Errorf("%s: %w: %s", c.argv[0], err, msg)
		}
		return fmt.Errorf("%s: %w", c.argv[0], err)
	}
	return nil
}
