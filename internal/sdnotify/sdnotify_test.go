package sdnotify

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// listen opens a datagram socket like systemd's notify socket. The path is
// kept short because unix socket paths are limited to ~100 bytes.
func listen(t *testing.T) (string, *net.UnixConn) {
	t.Helper()
	dir, err := os.MkdirTemp("", "sdn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "n")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return path, c
}

func recv(t *testing.T, c *net.UnixConn) string {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no notification received: %v", err)
	}
	return string(buf[:n])
}

func TestFromEnvWithoutSystemd(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	n := FromEnv()
	if n != nil {
		t.Fatalf("FromEnv() = %+v, want nil outside systemd", n)
	}
	// A nil notifier is usable and silent.
	if err := n.Ready("x"); err != nil {
		t.Fatal(err)
	}
	if err := n.Status("x"); err != nil {
		t.Fatal(err)
	}
	if err := n.Stopping(); err != nil {
		t.Fatal(err)
	}
	if d := n.WatchdogInterval(); d != 0 {
		t.Fatalf("WatchdogInterval() = %v, want 0", d)
	}
	n.Watchdog(context.Background(), func() bool { return true }) // returns at once
}

func TestFromEnvIgnoresUnsupportedSockets(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "vsock:2:1234")
	if n := FromEnv(); n != nil {
		t.Fatalf("FromEnv() = %+v, want nil for a vsock address", n)
	}
}

func TestMessages(t *testing.T) {
	path, c := listen(t)
	t.Setenv("NOTIFY_SOCKET", path)
	n := FromEnv()
	if n == nil {
		t.Fatal("FromEnv() = nil with NOTIFY_SOCKET set")
	}
	if v, ok := os.LookupEnv("NOTIFY_SOCKET"); ok {
		t.Fatalf("NOTIFY_SOCKET=%q still set; child processes would inherit it", v)
	}

	if err := n.Ready("capturing on eth0"); err != nil {
		t.Fatal(err)
	}
	if got, want := recv(t, c), "READY=1\nSTATUS=capturing on eth0"; got != want {
		t.Errorf("Ready sent %q, want %q", got, want)
	}
	if err := n.Status("12 packets\n3 sessions"); err != nil {
		t.Fatal(err)
	}
	if got, want := recv(t, c), "STATUS=12 packets 3 sessions"; got != want {
		t.Errorf("Status sent %q, want %q (newlines would start a new assignment)", got, want)
	}
	if err := n.Stopping(); err != nil {
		t.Fatal(err)
	}
	if got, want := recv(t, c), "STOPPING=1\nSTATUS=shutting down"; got != want {
		t.Errorf("Stopping sent %q, want %q", got, want)
	}
}

func TestWatchdogInterval(t *testing.T) {
	path, _ := listen(t)
	pid := strconv.Itoa(os.Getpid())
	for _, tc := range []struct {
		usec, pid string
		want      time.Duration
	}{
		{"", "", 0},
		{"120000000", "", 2 * time.Minute},
		{"120000000", pid, 2 * time.Minute},
		{"120000000", "1", 0}, // meant for another process
		{"junk", pid, 0},
		{"0", pid, 0},
	} {
		t.Setenv("NOTIFY_SOCKET", path)
		t.Setenv("WATCHDOG_USEC", tc.usec)
		t.Setenv("WATCHDOG_PID", tc.pid)
		n := FromEnv()
		if got := n.WatchdogInterval(); got != tc.want {
			t.Errorf("WATCHDOG_USEC=%q WATCHDOG_PID=%q: interval %v, want %v", tc.usec, tc.pid, got, tc.want)
		}
		for _, k := range []string{"WATCHDOG_USEC", "WATCHDOG_PID"} {
			if _, ok := os.LookupEnv(k); ok {
				t.Errorf("%s still set after FromEnv", k)
			}
		}
	}
}

func TestWatchdogPingsOnlyWhileAlive(t *testing.T) {
	path, c := listen(t)
	t.Setenv("NOTIFY_SOCKET", path)
	t.Setenv("WATCHDOG_USEC", "40000") // 40ms, pinged every 20ms
	n := FromEnv()

	var alive atomic.Bool
	alive.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); n.Watchdog(ctx, alive.Load) }()

	if got := recv(t, c); got != "WATCHDOG=1" {
		t.Fatalf("watchdog sent %q, want WATCHDOG=1", got)
	}
	alive.Store(false)
	// Drain a ping that may have been in flight when alive flipped.
	if err := c.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, _ = c.Read(make([]byte, 64))
	if err := c.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 64)); err == nil {
		t.Fatalf("watchdog pinged (%d bytes) while the service reported itself stuck", n)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Watchdog did not return after cancel")
	}
}

func TestSendFailsWhenSocketGone(t *testing.T) {
	path, c := listen(t)
	t.Setenv("NOTIFY_SOCKET", path)
	n := FromEnv()
	c.Close()
	os.Remove(path)
	if err := n.Status("x"); err == nil || !strings.Contains(err.Error(), "sdnotify") {
		t.Fatalf("Status to a missing socket: err = %v, want an sdnotify error", err)
	}
}
