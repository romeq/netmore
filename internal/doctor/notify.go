package doctor

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/romeq/netmore/internal/notify"
)

type endpoint struct {
	targets []string // target names using it
	addr    string   // host:port dialled (the proxy when one applies)
	via     string   // proxy URL, if any
	url     string
}

func (d *doctor) checkNotify(ctx context.Context) {
	eps := map[string]*endpoint{}
	var order []string
	for i, t := range d.cfg.Notify.Targets {
		raw, ok := notify.Endpoint(t)
		if !ok {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		name := t.Name
		if name == "" {
			name = fmt.Sprintf("targets[%d] (%s)", i, strings.ToLower(orDefault(t.Type, "ntfy")))
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443", "smtp": "587"}[u.Scheme]
		}
		addr, via := net.JoinHostPort(u.Hostname(), port), ""
		if u.Scheme == "http" || u.Scheme == "https" {
			if d.env.Proxy != nil {
				if p, err := d.env.Proxy(&http.Request{URL: u}); err == nil && p != nil {
					pp := p.Port()
					if pp == "" {
						pp = map[string]string{"http": "80", "https": "443"}[p.Scheme]
					}
					addr, via = net.JoinHostPort(p.Hostname(), pp), p.Redacted()
				}
			}
		}
		e := eps[addr]
		if e == nil {
			e = &endpoint{addr: addr, via: via, url: u.Scheme + "://" + u.Host}
			eps[addr] = e
			order = append(order, addr)
		}
		e.targets = append(e.targets, name)
	}
	if len(eps) == 0 || d.env.Dial == nil {
		return
	}
	type result struct {
		e   *endpoint
		err error
	}
	results := make([]result, len(order))
	var wg sync.WaitGroup
	for i, a := range order {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			c, err := d.env.Dial(cctx, "tcp", a)
			if err == nil {
				c.Close()
			}
			results[i] = result{eps[a], err}
		}()
	}
	wg.Wait()
	sort.SliceStable(results, func(i, j int) bool { return results[i].e.addr < results[j].e.addr })
	for _, r := range results {
		if r.err == nil {
			continue
		}
		what := r.e.url
		if r.e.via != "" {
			what = fmt.Sprintf("the proxy %s (for %s)", r.e.via, r.e.url)
		}
		fix := "If this host reaches the internet through a proxy, set HTTPS_PROXY (and NO_PROXY) in /etc/netmore/netmore.env; otherwise allow outgoing connections to " + r.e.addr + "."
		if d.facts.ufwOutDeny {
			fix = "UFW denies outgoing traffic by default on this host: sudo ufw allow out to any port " + portOf(r.e.addr) + " proto tcp (or a rule for this destination), or use a proxy via HTTPS_PROXY in /etc/netmore/netmore.env."
		}
		d.warn("notify.unreachable", fmt.Sprintf("Cannot connect to %s, used by %s: %v. Alerts will not be delivered.", what, strings.Join(r.e.targets, ", "), shortErr(r.err)), fix)
	}
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

func shortErr(err error) string {
	var oe *net.OpError
	if e, ok := err.(*net.OpError); ok {
		oe = e
		if oe.Err != nil {
			return oe.Err.Error()
		}
	}
	return err.Error()
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
