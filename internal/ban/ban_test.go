package ban

import (
	"context"
	"errors"
	"fmt"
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
	res, skipped := m.Ban(context.Background(), ip, netip.Prefix{}, "scan_report", "scan")
	if skipped || len(res) != 2 || res[0].Err != nil || res[1].Err == nil || res[1].Backend != "b" {
		t.Fatalf("results %+v skipped %v", res, skipped)
	}
	if ok.calls[0].Duration != 6*time.Hour || ok.calls[0].Kind != "scan_report" {
		t.Errorf("request %+v", ok.calls[0])
	}
	if _, skipped := m.Ban(context.Background(), ip, netip.Prefix{}, "scan_report", "again"); !skipped {
		t.Error("second ban within recheck should be skipped")
	}

	m = NewManager(time.Hour, 0, bad)
	if _, skipped := m.Ban(context.Background(), ip, netip.Prefix{}, "x", "y"); skipped {
		t.Fatal("first ban skipped")
	}
	if _, skipped := m.Ban(context.Background(), ip, netip.Prefix{}, "x", "y"); skipped {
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

func TestManagerBansNetworksOnce(t *testing.T) {
	f := &fake{name: "a"}
	m := NewManager(time.Hour, 0, f)
	ctx := context.Background()
	net := netip.MustParsePrefix("2001:db8:1:2::/64")
	a, b := netip.MustParseAddr("2001:db8:1:2::1"), netip.MustParseAddr("2001:db8:1:2::2")
	m.Ban(ctx, a, net, "k", "r")
	if _, skipped := m.Ban(ctx, b, net, "k", "r"); skipped {
		t.Fatal("a second address of the network was skipped")
	}
	if _, skipped := m.Ban(ctx, a, net, "k", "r"); !skipped {
		t.Error("a repeat was not skipped")
	}
	ip4 := netip.MustParseAddr("198.51.100.7")
	m.Ban(ctx, ip4, netip.PrefixFrom(ip4, 32), "k", "r")
	if len(f.calls) != 3 || f.calls[0].Net != net || f.calls[1].Net.IsValid() || f.calls[1].IP != b || f.calls[2].Net.IsValid() {
		t.Fatalf("calls %+v", f.calls)
	}

	// Banning the address alone is not a failure to retry.
	f = &fake{name: "a", err: fmt.Errorf("%w: ignoreip", ErrAddressOnly)}
	m = NewManager(time.Hour, 0, f)
	m.Ban(ctx, a, net, "k", "r")
	if _, skipped := m.Ban(ctx, a, net, "k", "r"); !skipped {
		t.Error("retried after banning the address only")
	}
}

func TestCommandNetPlaceholder(t *testing.T) {
	c, _ := NewCommand([]string{"csf", "-td", "{net}", "{ip}"}, 0)
	net := netip.MustParsePrefix("2001:db8:1:2::/64")
	if got := strings.Join(c.Args(Request{IP: netip.MustParseAddr("2001:db8:1:2::1"), Net: net}), " "); got != "csf -td 2001:db8:1:2::/64 2001:db8:1:2::1" {
		t.Errorf("args %q", got)
	}
	if got := strings.Join(c.Args(Request{IP: netip.MustParseAddr("198.51.100.7")}), " "); got != "csf -td 198.51.100.7 198.51.100.7" {
		t.Errorf("args %q", got)
	}
}

type timedFake struct{ fake }

func (t *timedFake) Timed() bool { return true }

// Only a backend that applies the requested duration may report one.
func TestResultDuration(t *testing.T) {
	m := NewManager(time.Hour, 6*time.Hour, &timedFake{fake{name: "crowdsec"}}, &fake{name: "fail2ban"})
	res, _ := m.Ban(context.Background(), netip.MustParseAddr("198.51.100.7"), netip.Prefix{}, "scan_report", "scan")
	if res[0].Duration != 6*time.Hour || res[1].Duration != 0 {
		t.Errorf("durations %v, %v", res[0].Duration, res[1].Duration)
	}
	for argv, want := range map[string]bool{"{seconds}": true, "{duration}": true, "{ip}": false} {
		c, err := NewCommand([]string{"ban", argv}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if c.Timed() != want {
			t.Errorf("%s: Timed() = %v", argv, c.Timed())
		}
	}
}
