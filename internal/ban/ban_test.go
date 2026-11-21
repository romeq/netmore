package ban

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fake struct {
	name  string
	err   error
	calls []Request
}

func (f *fake) Name() string { return f.name }
func (f *fake) Close()       {}
func (f *fake) Ban(_ context.Context, r Request) error {
	f.calls = append(f.calls, r)
	return f.err
}

func TestManagerRecheckAndPartialFailure(t *testing.T) {
	ok, bad := &fake{name: "a"}, &fake{name: "b", err: errors.New("boom")}
	m := NewManager(time.Hour, 6*time.Hour, ok, bad)
	ip := netip.MustParseAddr("198.51.100.7")
	res, skipped := m.Ban(context.Background(), ip, "scan_report", "scan")
	if skipped || len(res) != 2 || res[0].Err != nil || res[1].Err == nil || res[1].Backend != "b" {
		t.Fatalf("results %+v skipped %v", res, skipped)
	}
	if ok.calls[0].Duration != 6*time.Hour || ok.calls[0].Kind != "scan_report" {
		t.Errorf("request %+v", ok.calls[0])
	}
	if _, skipped := m.Ban(context.Background(), ip, "scan_report", "again"); !skipped {
		t.Error("second ban within recheck should be skipped")
	}

	m = NewManager(time.Hour, 0, bad)
	if _, skipped := m.Ban(context.Background(), ip, "x", "y"); skipped {
		t.Fatal("first ban skipped")
	}
	if _, skipped := m.Ban(context.Background(), ip, "x", "y"); skipped {
		t.Error("after every backend failed, the next event must retry")
	}
	if got := bad.calls[len(bad.calls)-1].Duration; got != 24*time.Hour {
		t.Errorf("default duration %v", got)
	}
}

func TestCommandPlaceholders(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	c, err := NewCommand([]string{"sh", "-c", `echo "$@" > "$0"`, out, "{ip}", "{family}", "{seconds}", "{kind}", "{duration}", "{reason}"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name() != "ban command sh" {
		t.Errorf("name %q", c.Name())
	}
	r := Request{IP: netip.MustParseAddr("2001:db8::1"), Kind: "scan_report", Reason: "two\nlines", Duration: 24 * time.Hour}
	if err := c.Ban(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if got := strings.TrimSpace(string(b)); got != "2001:db8::1 ipv6 86400 scan_report 24h0m0s two lines" {
		t.Errorf("args %q", got)
	}
	r.IP = netip.MustParseAddr("::ffff:192.0.2.9")
	if a := c.Args(r); a[4] != "192.0.2.9" || a[5] != "ipv4" {
		t.Errorf("mapped address: %v", a)
	}

	c, _ = NewCommand([]string{"sh", "-c", "echo refused >&2; exit 3"}, time.Second)
	if err := c.Ban(context.Background(), r); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("err = %v", err)
	}
	if _, err := NewCommand(nil, 0); err == nil {
		t.Error("empty command accepted")
	}
}

// A ban script that leaves a child running must not hold the engine past its
// timeout, and still counts as a ban when it exited 0.
func TestCommandDoesNotWaitForLeftoverChildren(t *testing.T) {
	c, err := NewCommand([]string{"sh", "-c", "sleep 10 & echo banned {ip}"}, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = c.Ban(context.Background(), Request{IP: netip.MustParseAddr("198.51.100.7")})
	if d := time.Since(start); err != nil || d > 3*time.Second {
		t.Fatalf("err=%v after %v", err, d)
	}
	c, _ = NewCommand([]string{"sh", "-c", "sleep 10"}, 200*time.Millisecond)
	if err := c.Ban(context.Background(), Request{IP: netip.MustParseAddr("198.51.100.7")}); err == nil {
		t.Error("a command killed at its timeout counted as a ban")
	}
}
