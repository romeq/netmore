package doctor

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/romeq/netmore/internal/hostnet"
)

// capturedInterfaces mirrors capture.DefaultInterface when no interfaces are
// configured. ok is false when the choice cannot be predicted.
func (d *doctor) capturedInterfaces(routes []string) (ifaces []string, ok bool) {
	if len(d.cfg.Interfaces) > 0 {
		return d.cfg.Interfaces, true
	}
	for _, vpnOK := range []bool{false, true} {
		for _, r := range routes {
			if !hostnet.IsVirtual(r) && (vpnOK || !hostnet.IsVPN(r)) {
				return []string{r}, true
			}
		}
	}
	return nil, false
}

func (d *doctor) checkCapture(ctx context.Context) {
	if !d.cfg.Capture.Enabled {
		return
	}
	routes := hostnet.DefaultRouteInterfaces(d.env.Root)
	ifaces, ok := d.capturedInterfaces(routes)
	if !ok || slices.Contains(ifaces, "any") {
		return
	}
	sysNet := d.env.exists("/sys/class/net")
	var present []string
	for _, i := range ifaces {
		if sysNet && !d.env.exists("/sys/class/net/"+i) {
			d.warn("capture.interface-missing", fmt.Sprintf("Capture interface %s does not exist on this host (renamed by udev/netplan, or a typo).", i),
				"Set interfaces to an existing interface (`ip -br link`), or leave it empty to follow the default route.")
			continue
		}
		present = append(present, i)
	}
	if len(d.cfg.Interfaces) > 0 && len(routes) > 0 && !slices.ContainsFunc(present, func(i string) bool { return slices.Contains(routes, i) }) {
		d.info("capture.not-default-route", fmt.Sprintf("NetMore captures on %s, but this host's default route is via %s: scans of its main address are not seen.",
			strings.Join(ifaces, ", "), strings.Join(routes, ", ")),
			fmt.Sprintf("Set interfaces: [%s] (or add it), or leave interfaces empty.", routes[0]))
	}
	if d.env.Addrs != nil {
		if addrs, err := d.env.Addrs(); err == nil {
			var missed []string
			for name, as := range addrs {
				if slices.Contains(ifaces, name) || hostnet.IsVirtual(name) {
					continue
				}
				for _, a := range as {
					if isPublic(a) {
						missed = append(missed, fmt.Sprintf("%s (%s)", name, a))
						break
					}
				}
			}
			slices.Sort(missed)
			if len(missed) > 0 {
				d.info("capture.uncaptured", "These interfaces have public addresses but are not captured, so scans arriving on them are not seen: "+strings.Join(missed, ", ")+".",
					"Add them to interfaces, or use interfaces: [any].")
			}
		}
	}
	if d.env.XDP != nil {
		for _, i := range present {
			if on, err := d.env.XDP(i); err == nil && on {
				d.warn("capture.xdp", fmt.Sprintf("An XDP program is attached to %s (Cilium or Calico acceleration, a DDoS filter, ...): packets it drops or redirects never reach packet capture, so scans it handles are invisible.", i),
					"Capture on an interface without XDP, or disable XDP acceleration for that interface if full visibility matters more.")
			}
		}
	}
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// isPublic excludes RFC 1918, CGNAT (Tailscale), ULA and link-local
// addresses: a second NIC on those is usually a management or overlay
// network, not a place scans come from.
func isPublic(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}
