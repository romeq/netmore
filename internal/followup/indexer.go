package followup

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
)

type indexer struct {
	name     string
	suffixes []string
	asns     []uint
}

// builtinIndexers are internet-wide scanning services that publish their
// data. A reverse-DNS suffix is only listed when it is the domain the
// service's own website is served from: anyone can point their PTR record at
// any name, but only the domain's owner can make that name resolve back to
// the address, and the match requires that forward confirmation. Suffixes
// seen only in third-party reports (censys-scanner.com, binaryedge.ninja,
// probe.onyphe.net, internet-measurement.com, …) are left to
// followup.indexers.reverse_dns.
var builtinIndexers = []indexer{
	// AS numbers listed for blocking at
	// https://docs.censys.com/docs/opt-out-of-data-collection
	{name: "Censys", asns: []uint{398324, 398705, 398722}},
	// Shodan's own domain (https://help.shodan.io/the-basics/what-is-shodan).
	{name: "Shodan", suffixes: []string{"shodan.io"}},
	// Shadowserver's own domain
	// (https://shadowserver.org/faq/why-are-your-ips-scanning-my-network).
	{name: "Shadowserver", suffixes: []string{"shadowserver.org"}},
	// Stretchoid's own domain and opt-out page (https://stretchoid.com/).
	{name: "Stretchoid", suffixes: []string{"stretchoid.com"}},
}

// Indexers recognises addresses of known internet indexers.
type Indexers struct {
	list       []indexer
	dns        bool
	lookupHost func(context.Context, string) ([]string, error)
	// timeout bounds each forward lookup, like the origin lookup's.
	timeout time.Duration
}

// NewIndexers builds the matcher from the built-in list plus extra suffixes
// and AS numbers. With dns false (origin.reverse_dns off) only AS numbers
// match. A nil lookupHost uses the system resolver.
func NewIndexers(extraSuffixes []string, extraASNs []uint, dns bool, lookupHost func(context.Context, string) ([]string, error)) *Indexers {
	if lookupHost == nil {
		lookupHost = net.DefaultResolver.LookupHost
	}
	x := &Indexers{list: append([]indexer(nil), builtinIndexers...), dns: dns, lookupHost: lookupHost, timeout: 2 * time.Second}
	for _, s := range extraSuffixes {
		if s = normName(s); s != "" {
			x.list = append(x.list, indexer{name: s, suffixes: []string{s}})
		}
	}
	for _, n := range extraASNs {
		x.list = append(x.list, indexer{name: "AS" + strconv.FormatUint(uint64(n), 10), asns: []uint{n}})
	}
	return x
}

func normName(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

func hasSuffix(name, suffix string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

// Match returns the name of the indexer ip belongs to, or "". o carries the
// address's reverse DNS names and AS number from the origin lookup.
func (x *Indexers) Match(ctx context.Context, ip netip.Addr, o *event.Origin) string {
	if x == nil || o == nil {
		return ""
	}
	ip = ip.Unmap()
	for _, ix := range x.list {
		for _, n := range ix.asns {
			if o.ASN != 0 && o.ASN == n {
				return ix.name
			}
		}
	}
	if !x.dns {
		return ""
	}
	for _, ptr := range o.ReverseDNS {
		name := normName(ptr)
		for _, ix := range x.list {
			for _, s := range ix.suffixes {
				if hasSuffix(name, s) && x.confirmed(ctx, ptr, ip) {
					return ix.name
				}
			}
		}
	}
	return ""
}

// confirmed reports whether name resolves back to ip.
func (x *Indexers) confirmed(ctx context.Context, name string, ip netip.Addr) bool {
	ctx, cancel := context.WithTimeout(ctx, x.timeout)
	defer cancel()
	addrs, err := x.lookupHost(ctx, name)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if p, err := netip.ParseAddr(a); err == nil && p.Unmap() == ip {
			return true
		}
	}
	return false
}
