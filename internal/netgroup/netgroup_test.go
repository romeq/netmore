package netgroup

import (
	"net/netip"
	"testing"
)

func TestOf(t *testing.T) {
	onLink := netip.MustParsePrefix("2001:db8:5::/64")
	g := Grouper{Bits: 64, Local: func(p netip.Prefix) bool { return p.Overlaps(onLink) }}
	for addr, want := range map[string]string{
		"2001:db8:1:2:aaaa::1":   "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb::9":   "2001:db8:1:2::/64",
		"203.0.113.7":            "203.0.113.7/32",
		"::ffff:203.0.113.7":     "203.0.113.7/32",
		"2001:db8:5::77":         "2001:db8:5::77/128", // this host's network
		"fd00:1::5":              "fd00:1::5/128",      // unique local
		"fe80::1":                "fe80::1/128",
		"2001:db8:1:2:aaaa::1%x": "2001:db8:1:2::/64",
	} {
		if got := g.Of(netip.MustParseAddr(addr)).String(); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
	if got := (Grouper{Bits: 128}).Of(netip.MustParseAddr("2001:db8::1")); Wide(got) {
		t.Errorf("128 grouped: %s", got)
	}
	if got := (Grouper{}).Key(netip.MustParseAddr("2001:db8::1")); got != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("zero value grouped: %s", got)
	}
}
