// Package sdnotify speaks systemd's service notification protocol
// (sd_notify(3)) for Type=notify units: readiness, a status line for
// `systemctl status`, shutdown, and watchdog keep-alives. It needs neither cgo
// nor libsystemd.
package sdnotify

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Notifier sends state changes to the service manager. A nil *Notifier is
// valid and does nothing, so callers need not check whether NetMore was
// started by systemd.
type Notifier struct {
	addr     *net.UnixAddr
	watchdog time.Duration
}

// FromEnv returns a Notifier for the socket in NOTIFY_SOCKET, or nil when the
// process was not started by systemd with Type=notify. NOTIFY_SOCKET,
// WATCHDOG_USEC and WATCHDOG_PID are removed from the environment so that
// child processes (journalctl, fail2ban-client, command notifiers) do not
// inherit them.
func FromEnv() *Notifier {
	sock := os.Getenv("NOTIFY_SOCKET")
	usec := os.Getenv("WATCHDOG_USEC")
	pid := os.Getenv("WATCHDOG_PID")
	for _, k := range []string{"NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID"} {
		os.Unsetenv(k)
	}
	// Paths and abstract sockets ("@name", which Go maps to a leading NUL)
	// are what systemd uses on a host; vsock: addresses are for VMs.
	if sock == "" || (sock[0] != '/' && sock[0] != '@') {
		return nil
	}
	n := &Notifier{addr: &net.UnixAddr{Name: sock, Net: "unixgram"}}
	if pid == "" || pid == strconv.Itoa(os.Getpid()) {
		if us, err := strconv.ParseInt(usec, 10, 64); err == nil && us > 0 {
			n.watchdog = time.Duration(us) * time.Microsecond
		}
	}
	return n
}

func (n *Notifier) send(assignments ...string) error {
	if n == nil {
		return nil
	}
	c, err := net.DialUnix("unixgram", nil, n.addr)
	if err != nil {
		return fmt.Errorf("sdnotify: %w", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte(strings.Join(assignments, "\n"))); err != nil {
		return fmt.Errorf("sdnotify: %w", err)
	}
	return nil
}

// oneLine keeps a status on one line; a newline would start a new
// assignment in the protocol.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Ready tells systemd that start-up finished, so `systemctl start` returns and
// units ordered after this one may start.
func (n *Notifier) Ready(status string) error {
	return n.send("READY=1", "STATUS="+oneLine(status))
}

// Status sets the free-form line shown by `systemctl status`.
func (n *Notifier) Status(status string) error {
	return n.send("STATUS=" + oneLine(status))
}

// Stopping tells systemd that shutdown has begun.
func (n *Notifier) Stopping() error {
	return n.send("STOPPING=1", "STATUS=shutting down")
}

// WatchdogInterval is the unit's WatchdogSec= when the watchdog applies to
// this process, otherwise 0.
func (n *Notifier) WatchdogInterval() time.Duration {
	if n == nil {
		return 0
	}
	return n.watchdog
}

// Watchdog sends WATCHDOG=1 at half the watchdog interval for as long as
// alive reports true, and returns when ctx ends. If alive stays false for a
// whole interval, systemd treats the service as hung, aborts it (Go then
// prints every goroutine's stack to the journal) and, with Restart=, starts
// it again. Without a watchdog it returns at once.
func (n *Notifier) Watchdog(ctx context.Context, alive func() bool) {
	every := n.WatchdogInterval() / 2
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if alive() {
			_ = n.send("WATCHDOG=1")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
