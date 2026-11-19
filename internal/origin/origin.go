package origin

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	"netmore/internal/event"
)

type Config struct {
	ReverseDNS bool
	Timeout    time.Duration
	CityDB     string
	ASNDB      string
}

// Resolver enriches source addresses with reverse DNS and, when MaxMind
// databases are configured, location and network owner. No external
// lookup service is contacted besides the system DNS resolver.
type Resolver struct {
	cfg   Config
	city  *maxminddb.Reader
	asn   *maxminddb.Reader
	mu    sync.Mutex
	cache map[netip.Addr]cached
}

type cached struct {
	o  event.Origin
	at time.Time
}

func New(cfg Config) (*Resolver, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	r := &Resolver{cfg: cfg, cache: map[netip.Addr]cached{}}
	var err error
	if cfg.CityDB != "" {
		if r.city, err = maxminddb.Open(cfg.CityDB); err != nil {
			return nil, err
		}
	}
	if cfg.ASNDB != "" {
		if r.asn, err = maxminddb.Open(cfg.ASNDB); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *Resolver) Close() {
	if r.city != nil {
		r.city.Close()
	}
	if r.asn != nil {
		r.asn.Close()
	}
}

func classify(ip netip.Addr) string {
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate():
		return "private network"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	case netip.MustParsePrefix("100.64.0.0/10").Contains(ip):
		return "carrier-grade NAT"
	}
	return ""
}

func (r *Resolver) Lookup(ctx context.Context, ip netip.Addr) event.Origin {
	r.mu.Lock()
	if c, ok := r.cache[ip]; ok && time.Since(c.at) < time.Hour {
		r.mu.Unlock()
		return c.o
	}
	r.mu.Unlock()

	o := event.Origin{IP: ip.String(), Network: classify(ip)}
	if r.cfg.ReverseDNS {
		ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
		names, _ := net.DefaultResolver.LookupAddr(ctx, ip.String())
		cancel()
		for _, n := range names {
			o.ReverseDNS = append(o.ReverseDNS, strings.TrimSuffix(n, "."))
		}
	}
	if r.city != nil {
		var rec struct {
			City struct {
				Names map[string]string `maxminddb:"names"`
			} `maxminddb:"city"`
			Country struct {
				ISOCode string            `maxminddb:"iso_code"`
				Names   map[string]string `maxminddb:"names"`
			} `maxminddb:"country"`
		}
		if r.city.Lookup(ip).Decode(&rec) == nil {
			o.City = rec.City.Names["en"]
			o.Country = rec.Country.Names["en"]
			o.CountryCode = rec.Country.ISOCode
		}
	}
	if r.asn != nil {
		var rec struct {
			Number uint   `maxminddb:"autonomous_system_number"`
			Org    string `maxminddb:"autonomous_system_organization"`
		}
		if r.asn.Lookup(ip).Decode(&rec) == nil {
			o.ASN, o.ASOrg = rec.Number, rec.Org
		}
	}

	r.mu.Lock()
	if len(r.cache) > 20000 {
		r.cache = map[netip.Addr]cached{}
	}
	r.cache[ip] = cached{o, time.Now()}
	r.mu.Unlock()
	return o
}
