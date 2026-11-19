package hostnet

import (
	"errors"
	"strings"
	"syscall"
)

// XDPAttached reports whether an XDP program is attached to iface. Packets
// such a program drops or redirects never reach packet capture.
func XDPAttached(iface string) (bool, error) {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return false, err
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return false, err
	}
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Type != syscall.RTM_NEWLINK {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			continue
		}
		var name string
		var xdp []byte
		for _, a := range attrs {
			switch a.Attr.Type {
			case iflaIfname:
				name = strings.TrimRight(string(a.Value), "\x00")
			case iflaXDP:
				xdp = a.Value
			}
		}
		if name == iface {
			return xdpAttached(xdp), nil
		}
	}
	return false, errors.New("interface " + iface + " not found")
}
