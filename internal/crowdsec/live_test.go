package crowdsec

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/ban"
)

// TestLiveLAPI bans a documentation address through a real CrowdSec LAPI.
// It runs only when NETMORE_TEST_LAPI_CREDENTIALS names a credentials file
// from `cscli machines add --auto -f FILE`.
func TestLiveLAPI(t *testing.T) {
	cred := os.Getenv("NETMORE_TEST_LAPI_CREDENTIALS")
	if cred == "" {
		t.Skip("NETMORE_TEST_LAPI_CREDENTIALS not set")
	}
	c, err := New(Config{Credentials: cred, URL: os.Getenv("NETMORE_TEST_LAPI_URL")}, "test")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, ip := range []string{"198.51.100.77", "2001:db8::77"} {
		if err := c.Ban(ctx, ban.Request{IP: netip.MustParseAddr(ip), Kind: "scan_report", Reason: "live test", Duration: 2 * time.Hour}); err != nil {
			t.Fatalf("%s: %v", ip, err)
		}
	}
}
