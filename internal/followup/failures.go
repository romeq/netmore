package followup

import (
	"net/netip"
	"sort"
	"time"

	"github.com/romeq/netmore/internal/event"
)

const maxFailureSources = 100000

// AddrEntry is an entry for one address.
type AddrEntry struct {
	Addr  netip.Addr
	Entry event.Entry
}

// Failures rolls up failed SSH logins from addresses that are not watched:
// one ssh_failures entry per address once it has had no failure for quiet.
type Failures struct {
	quiet time.Duration
	m     map[netip.Addr]*Batch
}

func NewFailures(quiet time.Duration) *Failures {
	return &Failures{quiet: quiet, m: map[netip.Addr]*Batch{}}
}

// Add merges a failure entry. When maxFailureSources addresses are pending,
// failures from further addresses are dropped until some are flushed.
func (f *Failures) Add(addr netip.Addr, e event.Entry) {
	addr = addr.Unmap()
	b := f.m[addr]
	if b == nil {
		if len(f.m) >= maxFailureSources {
			return
		}
		b = NewBatch(0)
		f.m[addr] = b
	}
	b.Add(e)
}

// Tick returns the roll-ups of addresses quiet for at least quiet.
func (f *Failures) Tick(now time.Time) []AddrEntry {
	var out []AddrEntry
	for addr, b := range f.m {
		for _, e := range b.Entries() {
			if now.Sub(e.Last) < f.quiet {
				continue
			}
			out = append(out, AddrEntry{addr, e})
			delete(f.m, addr)
		}
	}
	sortAddrEntries(out)
	return out
}

// Drain returns every pending roll-up (clean stop).
func (f *Failures) Drain() []AddrEntry {
	var out []AddrEntry
	for addr, b := range f.m {
		for _, e := range b.Entries() {
			out = append(out, AddrEntry{addr, e})
		}
	}
	f.m = map[netip.Addr]*Batch{}
	sortAddrEntries(out)
	return out
}

func sortAddrEntries(es []AddrEntry) {
	sort.Slice(es, func(i, j int) bool { return es[i].Addr.Less(es[j].Addr) })
}
