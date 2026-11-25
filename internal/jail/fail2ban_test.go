package jail

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/ban"
)

func TestClientAndLogModes(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "bans.log")
	j, err := New(Config{Mode: "both", LogPath: logPath})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var calls [][]string
	j.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		return []byte("1"), nil
	}
	j.RefreshIgnore(context.Background())
	ip := netip.MustParseAddr("198.51.100.23")
	if err := j.Ban(context.Background(), ban.Request{IP: ip, Kind: "scan_alert", Reason: "TCP SYN scan \"-sS\"\nnext"}); err != nil {
		t.Fatal(err)
	}
	if j.Name() != "fail2ban jail netmore" {
		t.Errorf("name %q", j.Name())
	}
	if len(calls) != 2 || strings.Join(calls[0], " ") != "fail2ban-client -d" || strings.Join(calls[1], " ") != "fail2ban-client set netmore banip 198.51.100.23" {
		t.Errorf("calls: %v", calls)
	}
	b, _ := os.ReadFile(logPath)
	line := string(b)
	// Same expression as contrib/fail2ban/filter.d/netmore.conf, with the
	// date stripped as fail2ban does and <HOST> expanded.
	failregex := regexp.MustCompile(`^\s*netmore\[\d+\]: BAN (\S+)(?:\s|$)`)
	m := failregex.FindStringSubmatch(line[len("2006-01-02 15:04:05"):])
	if m == nil || m[1] != "198.51.100.23" || strings.Count(line, "\n") != 1 {
		t.Errorf("log line %q", line)
	}
}

func TestClientFailureIsReported(t *testing.T) {
	j, _ := New(Config{Mode: "client"})
	j.ignoreAt = time.Now() // no ignoreip lookup in this test
	j.run = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("Sorry but the jail 'netmore' does not exist"), errors.New("exit status 255")
	}
	r := ban.Request{IP: netip.MustParseAddr("192.0.2.1"), Kind: "x", Reason: "y"}
	if err := j.Ban(context.Background(), r); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("err = %v", err)
	}
	j.run = func(context.Context, string, ...string) ([]byte, error) { return []byte("1"), nil }
	if err := j.Ban(context.Background(), r); err != nil {
		t.Fatalf("retry after failure: %v", err)
	}
}

// `fail2ban-client set <jail> banip` ignores the jail's ignoreip, so the
// jail backend applies it before asking.
func TestIgnoreIPHonoured(t *testing.T) {
	j, _ := New(Config{Mode: "client"})
	var banips, dumps int
	j.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "-d" {
			dumps++
			return []byte("['add', 'netmore', 'polling']\n['set', 'netmore', 'addignoreip', '127.0.0.1/8', '::1', '203.0.113.0/24', 'gw.example.com']\n"), nil
		}
		banips++
		return []byte("1"), nil
	}
	j.RefreshIgnore(context.Background())
	err := j.Ban(context.Background(), ban.Request{IP: netip.MustParseAddr("203.0.113.5")})
	if !errors.Is(err, ban.ErrIgnored) || !strings.Contains(err.Error(), "ignoreip 203.0.113.0/24") || banips != 0 {
		t.Fatalf("err=%v banips=%d", err, banips)
	}
	if err := j.Ban(context.Background(), ban.Request{IP: netip.MustParseAddr("198.51.100.1")}); err != nil || banips != 1 {
		t.Fatalf("err=%v banips=%d", err, banips)
	}
	if why, ok := j.Exempt(netip.MustParseAddr("::ffff:203.0.113.5")); !ok || why != "fail2ban jail netmore (ignoreip 203.0.113.0/24)" {
		t.Errorf("Exempt = %q, %v", why, ok)
	}
	if _, ok := j.Exempt(netip.MustParseAddr("198.51.100.1")); ok {
		t.Error("198.51.100.1 exempt")
	}
	if dumps != 1 {
		t.Errorf("ignoreip read %d times, want once per %s", dumps, ignoreRefresh)
	}
}

// A source's IPv6 network is banned after its address, unless ignoreip
// overlaps it; log mode can only ban the address.
func TestNetworkBans(t *testing.T) {
	var calls []string
	j, _ := New(Config{Mode: "client"})
	j.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "-d" {
			return []byte("['add', 'netmore', 'polling']\n['set', 'netmore', 'addignoreip', '2001:db8:1:3::7']\n"), nil
		}
		calls = append(calls, args[len(args)-1])
		return []byte("1"), nil
	}
	j.RefreshIgnore(context.Background())
	ip := netip.MustParseAddr("2001:db8:1:2::1")
	if err := j.Ban(context.Background(), ban.Request{IP: ip, Net: netip.MustParsePrefix("2001:db8:1:2::/64")}); err != nil {
		t.Fatal(err)
	}
	err := j.Ban(context.Background(), ban.Request{IP: netip.MustParseAddr("2001:db8:1:3::1"), Net: netip.MustParsePrefix("2001:db8:1:3::/64")})
	if !errors.Is(err, ban.ErrAddressOnly) || !strings.Contains(err.Error(), "ignoreip 2001:db8:1:3::7/128") {
		t.Errorf("err = %v", err)
	}
	if strings.Join(calls, " ") != "2001:db8:1:2::1 2001:db8:1:2::/64 2001:db8:1:3::1" {
		t.Errorf("banip calls %v", calls)
	}
	l, _ := New(Config{Mode: "log", LogPath: filepath.Join(t.TempDir(), "bans.log")})
	defer l.Close()
	l.ignoreAt = time.Now()
	if err := l.Ban(context.Background(), ban.Request{IP: ip, Net: netip.MustParsePrefix("2001:db8:1:2::/64")}); !errors.Is(err, ban.ErrAddressOnly) {
		t.Errorf("log mode: %v", err)
	}
}
