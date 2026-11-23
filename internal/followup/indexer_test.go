package followup

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
)

func fakeDNS(m map[string][]string) func(context.Context, string) ([]string, error) {
	return func(_ context.Context, name string) ([]string, error) {
		if a, ok := m[name]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
}

var idxAddr = netip.MustParseAddr("198.51.100.7")

func TestForwardConfirmedPTRIsIndexer(t *testing.T) {
	x := NewIndexers(nil, nil, true, fakeDNS(map[string][]string{"census1.shodan.io": {"198.51.100.7"}}))
	o := &event.Origin{IP: idxAddr.String(), ReverseDNS: []string{"census1.shodan.io"}}
	if got := x.Match(context.Background(), idxAddr, o); got != "Shodan" {
		t.Errorf("Match = %q, want Shodan", got)
	}
}

func TestSpoofedPTRIsNotIndexer(t *testing.T) {
	x := NewIndexers(nil, nil, true, fakeDNS(map[string][]string{"scanner.shodan.io": {"192.0.2.99"}}))
	for _, name := range []string{"scanner.shodan.io", "unresolvable.shodan.io"} {
		o := &event.Origin{IP: idxAddr.String(), ReverseDNS: []string{name}}
		if got := x.Match(context.Background(), idxAddr, o); got != "" {
			t.Errorf("PTR %s: Match = %q, want no indexer", name, got)
		}
	}
}

func TestSuffixBoundary(t *testing.T) {
	x := NewIndexers(nil, nil, true, fakeDNS(map[string][]string{"evilshodan.io": {"198.51.100.7"}}))
	o := &event.Origin{IP: idxAddr.String(), ReverseDNS: []string{"evilshodan.io"}}
	if got := x.Match(context.Background(), idxAddr, o); got != "" {
		t.Errorf("Match = %q", got)
	}
}

func TestExtraSuffixAndASN(t *testing.T) {
	x := NewIndexers([]string{"scan.example.org"}, []uint{64500}, true, fakeDNS(map[string][]string{"a.SCAN.example.org.": {"198.51.100.7"}}))
	o := &event.Origin{IP: idxAddr.String(), ReverseDNS: []string{"a.SCAN.example.org."}}
	if got := x.Match(context.Background(), idxAddr, o); got != "scan.example.org" {
		t.Errorf("suffix Match = %q", got)
	}
	if got := x.Match(context.Background(), idxAddr, &event.Origin{ASN: 64500}); got != "AS64500" {
		t.Errorf("ASN Match = %q", got)
	}
	if got := x.Match(context.Background(), idxAddr, &event.Origin{ASN: 398324}); got != "Censys" {
		t.Errorf("built-in ASN Match = %q", got)
	}
}

func TestNoDNSMeansASNOnly(t *testing.T) {
	x := NewIndexers(nil, []uint{64500}, false, func(context.Context, string) ([]string, error) {
		t.Fatal("DNS lookup with reverse_dns off")
		return nil, nil
	})
	o := &event.Origin{IP: idxAddr.String(), ReverseDNS: []string{"census1.shodan.io"}}
	if got := x.Match(context.Background(), idxAddr, o); got != "" {
		t.Errorf("Match = %q", got)
	}
	o.ASN = 64500
	if got := x.Match(context.Background(), idxAddr, o); got != "AS64500" {
		t.Errorf("ASN Match = %q", got)
	}
}

func TestMappedAddressMatches(t *testing.T) {
	x := NewIndexers(nil, nil, true, fakeDNS(map[string][]string{"census1.shodan.io": {"198.51.100.7"}}))
	o := &event.Origin{ReverseDNS: []string{"census1.shodan.io"}}
	if got := x.Match(context.Background(), netip.MustParseAddr("::ffff:198.51.100.7"), o); got != "Shodan" {
		t.Errorf("Match = %q", got)
	}
}

// Review (re-graded): forward confirmation must not wait on a slow resolver
// longer than the origin lookup does.
func TestForwardLookupHasTimeout(t *testing.T) {
	x := NewIndexers(nil, nil, true, func(ctx context.Context, _ string) ([]string, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("forward lookup without a deadline")
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	x.timeout = 50 * time.Millisecond
	start := time.Now()
	o := &event.Origin{ReverseDNS: []string{"census1.shodan.io"}}
	if got := x.Match(context.Background(), idxAddr, o); got != "" || time.Since(start) > time.Second {
		t.Errorf("Match = %q after %s", got, time.Since(start))
	}
}
