package origin

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// A scanner that controls its PTR zone can make every lookup run into the
// timeout; the engine waits on each one, so lookups must stop once they
// take more than their share of time.
func TestReverseDNSStopsWhenLookupsHang(t *testing.T) {
	r, err := New(Config{ReverseDNS: true, Timeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	r.lookupAddr = func(ctx context.Context, _ string) ([]string, error) {
		calls.Add(1)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	for i := range 200 {
		r.Lookup(context.Background(), netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i)}))
	}
	// Unbounded, this is 200 timeouts (4s).
	if n, d := calls.Load(), time.Since(start); n > 10 || d > time.Second {
		t.Fatalf("%d lookups in %v", n, d)
	}

	r.lookupAddr = func(context.Context, string) ([]string, error) { return []string{"host.example."}, nil }
	r.debt = 0
	ip := netip.MustParseAddr("2001:db8:1::1")
	if o := r.Lookup(context.Background(), ip); len(o.ReverseDNS) != 1 || o.ReverseDNS[0] != "host.example" {
		t.Fatalf("lookup within budget: %+v", o)
	}
}
