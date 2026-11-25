// Package netgroup decides which source addresses count as one source. An
// IPv6 host can use any address of its prefix (privacy extensions, or a
// whole routed /64), so counting and banning exact addresses would let it
// rotate past every threshold and ban. IPv6 sources count by prefix; IPv4
// addresses, and IPv6 addresses on networks this host is on, count on
// their own.
package netgroup

import "net/netip"

type Grouper struct {
	// Bits is the prefix length IPv6 sources are grouped by; 0 or 128
	// groups nothing.
	Bits int
	// Local reports whether a prefix holds an address of this host: the
	// hosts there are its neighbours, not one source. Nil means none does.
	Local func(netip.Prefix) bool
}

// Of returns a's group: its prefix of g.Bits, or a alone.
func (g Grouper) Of(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	if g.Bits > 0 && g.Bits < 128 && a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() {
		if p := netip.PrefixFrom(a, g.Bits).Masked(); g.Local == nil || !g.Local(p) {
			return p
		}
	}
	return netip.PrefixFrom(a, a.BitLen())
}

// Key returns the address that stands for a's group in a map.
func (g Grouper) Key(a netip.Addr) netip.Addr { return g.Of(a).Addr() }

// Wide reports whether p holds more than one address.
func Wide(p netip.Prefix) bool { return p.IsValid() && p.Bits() < p.Addr().BitLen() }
