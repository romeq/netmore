package engine

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/ban"
	"github.com/romeq/netmore/internal/event"
)

// issued is a ban NetMore issued.
type issued struct {
	at       time.Time
	ip       netip.Addr
	nets     []netip.Prefix
	backends []event.BanBackend
}

func (b *issued) covers(ip netip.Addr) bool {
	if b == nil {
		return false
	}
	if b.ip == ip.Unmap() {
		return true
	}
	for _, n := range b.nets {
		if n.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// remember records a ban of ip by backends, for events that come later.
func (h *history) remember(at time.Time, ip netip.Addr, backends []event.BanBackend) {
	b := &issued{at: at, ip: ip.Unmap()}
	for _, x := range backends {
		if !x.Banned() {
			continue
		}
		b.backends = append(b.backends, x)
		if n, err := netip.ParsePrefix(x.Net); err == nil {
			b.nets = append(b.nets, n)
		}
	}
	h.lastBan = b
	if len(b.nets) > 0 {
		h.netBan = b
	}
}

// prior is the latest ban of ip, or of a network it is in, from before an
// event that began at began, or nil.
func (h *history) prior(ip netip.Addr, began time.Time) *event.PriorBan {
	b := h.lastBan
	if !b.covers(ip) {
		if b = h.netBan; !b.covers(ip) {
			return nil
		}
	}
	p := &event.PriorBan{At: b.at, Backends: b.backends, During: b.at.After(began)}
	for _, x := range b.backends {
		if x.Duration == 0 {
			p.Until = time.Time{}
			break
		}
		if end := b.at.Add(x.Duration); end.After(p.Until) {
			p.Until = end
		}
	}
	return p
}

// standing is the outcome of an event whose source was not banned because of
// it: nil when there is nothing to say.
func standing(prior *event.PriorBan, began time.Time, reason string) *event.BanOutcome {
	switch {
	case prior != nil && prior.InForce(began):
		return &event.BanOutcome{State: event.BanActive, At: prior.At, Prior: prior}
	case prior != nil || reason != "":
		return &event.BanOutcome{State: event.BanSkipped, Reason: reason, Prior: prior}
	}
	return nil
}

func outcomeOf(results []ban.Result) (event.BanState, []event.BanBackend) {
	state := event.BanSkipped
	var out []event.BanBackend
	for _, r := range results {
		b := event.BanBackend{Name: r.Backend}
		switch {
		case errors.Is(r.Err, ban.ErrIgnored):
			b.Exempt = r.Err.Error()
		case errors.Is(r.Err, ban.ErrAddressOnly):
			b.Duration, b.Note = r.Duration, r.Err.Error()
		case r.Err != nil:
			b.Err = r.Err.Error()
		default:
			b.Duration = r.Duration
			if r.NetBanned() {
				b.Net = r.Net.String()
			}
		}
		switch {
		case b.Banned():
			state = event.BanDone
		case b.Err != "" && state != event.BanDone:
			state = event.BanFailed
		}
		out = append(out, b)
	}
	return state, out
}

// restoreBan remembers a stored ban, so that a restart does not make a
// banned source look unbanned.
func (e *Engine) restoreBan(ev *event.Event) {
	ip, err := netip.ParseAddr(ev.Source)
	if ev.Kind != event.Ban || err != nil || len(e.hist) >= maxHistory {
		return
	}
	var backends []event.BanBackend
	if ev.Ban != nil {
		backends = ev.Ban.Backends
	} else {
		// Stored before events carried the outcome.
		for line := range strings.SplitSeq(ev.Summary, "\n") {
			via, ok := strings.CutPrefix(line, "Via: ")
			if !ok {
				continue
			}
			if i := strings.LastIndex(via, " ("); i >= 0 {
				via = via[:i]
			}
			for name := range strings.SplitSeq(via, ", ") {
				backends = append(backends, event.BanBackend{Name: name})
			}
		}
	}
	e.history(ip).remember(ev.Time, ip, backends)
}
