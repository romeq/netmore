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
	ip := netip.MustParseAddr("198.51.100.23")
	ok, err := j.Ban(context.Background(), ip, "scan_alert", "TCP SYN scan \"-sS\"\nnext")
	if !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if ok, _ := j.Ban(context.Background(), ip, "scan_report", "again"); ok {
		t.Error("second ban within recheck should be skipped")
	}
	if len(calls) != 1 || strings.Join(calls[0], " ") != "fail2ban-client set netmore banip 198.51.100.23" {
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
	j.run = func(context.Context, string, ...string) ([]byte, error) {
		return []byte("Sorry but the jail 'netmore' does not exist"), errors.New("exit status 255")
	}
	ip := netip.MustParseAddr("192.0.2.1")
	if _, err := j.Ban(context.Background(), ip, "x", "y"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("err = %v", err)
	}
	j.run = func(context.Context, string, ...string) ([]byte, error) { return []byte("1"), nil }
	if ok, err := j.Ban(context.Background(), ip, "x", "y"); !ok || err != nil {
		t.Fatalf("retry after failure: ok=%v err=%v", ok, err)
	}
}
