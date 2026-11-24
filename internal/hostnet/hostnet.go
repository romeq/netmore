// Package hostnet reads facts about the host's network setup that other
// software influences: which interfaces carry the default route and through
// which gateways, which DNS resolvers the host uses, which interfaces belong
// to container runtimes, overlays and VPNs, and whether an XDP program sits
// in front of packet capture.
package hostnet

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	rtfUp      = 0x1
	rtfGateway = 0x2
	rtfReject  = 0x200
)

type route struct {
	iface  string
	metric uint64
}

// DefaultRouteInterfaces lists the interfaces that carry a default route,
// ordered by metric. /proc/net/route only shows the main table; ipv6_route
// shows every table (wg-quick and Tailscale add their own default routes),
// so IPv6 routes are used only on hosts without an IPv4 default route. root
// prefixes /proc (use "/" on a live system).
func DefaultRouteInterfaces(root string) []string {
	rs := defaultRoutes4(filepath.Join(root, "proc/net/route"))
	if len(rs) == 0 {
		rs = defaultRoutes6(filepath.Join(root, "proc/net/ipv6_route"))
	}
	slices.SortStableFunc(rs, func(a, b route) int {
		switch {
		case a.metric < b.metric:
			return -1
		case a.metric > b.metric:
			return 1
		}
		return 0
	})
	var out []string
	for _, r := range rs {
		if !slices.Contains(out, r.iface) {
			out = append(out, r.iface)
		}
	}
	return out
}

func defaultRoutes4(path string) []route {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []route
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 8 || fl[0] == "Iface" {
			continue
		}
		flags, err1 := strconv.ParseUint(fl[3], 16, 32)
		metric, err2 := strconv.ParseUint(fl[6], 10, 32)
		if err1 != nil || err2 != nil || fl[1] != "00000000" || fl[7] != "00000000" ||
			flags&rtfUp == 0 || flags&rtfReject != 0 || fl[0] == "lo" {
			continue
		}
		out = append(out, route{fl[0], metric})
	}
	if sc.Err() != nil {
		return nil
	}
	return out
}

func defaultRoutes6(path string) []route {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []route
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 10 {
			continue
		}
		metric, err1 := strconv.ParseUint(fl[5], 16, 32)
		flags, err2 := strconv.ParseUint(fl[8], 16, 32)
		if err1 != nil || err2 != nil || strings.Trim(fl[0], "0") != "" || fl[1] != "00" ||
			flags&rtfUp == 0 || flags&rtfReject != 0 || fl[9] == "lo" {
			continue
		}
		out = append(out, route{fl[9], metric})
	}
	if sc.Err() != nil {
		return nil
	}
	return out
}

// Gateways lists the next hops of the host's routes: the routers it cannot
// reach the network without. root prefixes /proc.
func Gateways(root string) []netip.Addr {
	var out []netip.Addr
	add := func(a netip.Addr) {
		if a.IsValid() && !a.IsUnspecified() && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	eachLine(filepath.Join(root, "proc/net/route"), func(fl []string) {
		if len(fl) < 4 || fl[0] == "Iface" {
			return
		}
		gw, err1 := strconv.ParseUint(fl[2], 16, 32)
		flags, err2 := strconv.ParseUint(fl[3], 16, 32)
		if err1 != nil || err2 != nil || flags&(rtfUp|rtfGateway) != rtfUp|rtfGateway {
			return
		}
		// The kernel prints the address's bytes as a native-endian number.
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(gw))
		add(netip.AddrFrom4(b))
	})
	eachLine(filepath.Join(root, "proc/net/ipv6_route"), func(fl []string) {
		if len(fl) < 10 {
			return
		}
		hop, err1 := hex.DecodeString(fl[4])
		flags, err2 := strconv.ParseUint(fl[8], 16, 32)
		if err1 != nil || err2 != nil || len(hop) != 16 || flags&(rtfUp|rtfGateway) != rtfUp|rtfGateway {
			return
		}
		add(netip.AddrFrom16([16]byte(hop)))
	})
	return out
}

// Resolvers lists the DNS servers in etc/resolv.conf and, for hosts behind
// systemd-resolved's stub, its upstream servers. root prefixes the paths.
func Resolvers(root string) []netip.Addr {
	var out []netip.Addr
	for _, p := range []string{"etc/resolv.conf", "run/systemd/resolve/resolv.conf"} {
		eachLine(filepath.Join(root, p), func(fl []string) {
			if len(fl) < 2 || fl[0] != "nameserver" {
				return
			}
			if a, err := netip.ParseAddr(fl[1]); err == nil && !slices.Contains(out, a.WithZone("")) {
				out = append(out, a.WithZone(""))
			}
		})
	}
	return out
}

func eachLine(path string, fn func(fields []string)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fn(strings.Fields(sc.Text()))
	}
}

// Interfaces created by container runtimes, Kubernetes CNIs, hypervisor NAT
// bridges and tunnels. Traffic to the host's own addresses does not arrive
// on them, so they are never a good default capture interface.
var virtualPrefixes = []string{
	"docker", "br-", "veth", "cni", "flannel", "cali", "cilium", "lxc", "lxdbr", "incusbr",
	"kube-", "vxlan", "tunl", "weave", "virbr", "vnet", "podman", "genev", "nodelocaldns",
	"cbr", "antrea", "ovs-", "dummy", "ip6tnl", "sit", "gre", "erspan",
}

var vpnPrefixes = []string{"wg", "tailscale", "zt", "nebula", "tun", "tap", "utun", "netbird", "wt"}

func hasPrefix(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// IsVirtual reports whether name looks like a container, CNI, bridge or
// tunnel interface that only carries traffic of guests and pods.
func IsVirtual(name string) bool { return hasPrefix(name, virtualPrefixes) }

// IsVPN reports whether name looks like a VPN or overlay-network interface
// (WireGuard, Tailscale, ZeroTier, Nebula, OpenVPN tun/tap, NetBird).
func IsVPN(name string) bool { return hasPrefix(name, vpnPrefixes) }

// Netlink attribute numbers from linux/if_link.h.
const (
	iflaIfname        = 3
	iflaXDP           = 43
	xdpAttrAttached   = 2
	xdpAttrProgID     = 4
	xdpAttachedDriver = 1
)

// xdpAttached reports whether the nested IFLA_XDP attributes say a program
// is attached (XDP_ATTACHED_DRV, _SKB, _HW or _MULTI).
func xdpAttached(nested []byte) bool {
	for len(nested) >= 4 {
		l := int(binary.NativeEndian.Uint16(nested[0:2]))
		typ := binary.NativeEndian.Uint16(nested[2:4])
		if l < 4 || l > len(nested) {
			return false
		}
		if typ == xdpAttrAttached && l >= 5 {
			return nested[4] != 0
		}
		next := (l + 3) &^ 3
		if next > len(nested) {
			return false
		}
		nested = nested[next:]
	}
	return false
}
