package hostnet

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultRouteInterfaces(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"+
		"eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"+
		"eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"+
		"wg0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n"+
		"eth9\t00000000\t0100A8C0\t0002\t0\t0\t10\t00000000\t0\t0\t0\n") // not RTF_UP
	writeFile(t, root, "proc/net/ipv6_route",
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n"+
			"00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n"+
			"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     ens5\n")
	// IPv4 only: the IPv6 file mixes every routing table.
	if got, want := DefaultRouteInterfaces(root), []string{"wg0", "eth0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := DefaultRouteInterfaces(t.TempDir()); got != nil {
		t.Errorf("empty root: %v", got)
	}

	writeFile(t, root, "proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n")
	if got, want := DefaultRouteInterfaces(root), []string{"eth0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("IPv6-only host: got %v, want %v", got, want)
	}
}

func TestIsVirtual(t *testing.T) {
	for _, n := range []string{"docker0", "br-1a2b3c", "veth9a8b", "cni0", "cali1234", "cilium_host", "kube-ipvs0", "flannel.1", "virbr0", "vxlan.calico", "tunl0", "lxdbr0", "podman0"} {
		if !IsVirtual(n) {
			t.Errorf("%s should be virtual", n)
		}
	}
	for _, n := range []string{"eth0", "ens18", "enp3s0", "vmbr0", "bond0", "eno1", "wlan0", "wg0", "tailscale0"} {
		if IsVirtual(n) {
			t.Errorf("%s should not be virtual", n)
		}
	}
	for _, n := range []string{"wg0", "tailscale0", "zt5u4y", "nebula1", "tun0", "wt0"} {
		if !IsVPN(n) {
			t.Errorf("%s should be a VPN", n)
		}
	}
	if IsVPN("eth0") || IsVPN("nm-bond") {
		t.Error("eth0 and NetworkManager's nm-bond are not VPNs")
	}
}

func rtattr(typ uint16, data []byte) []byte {
	b := make([]byte, 4, 4+len(data)+3)
	binary.NativeEndian.PutUint16(b[0:2], uint16(4+len(data)))
	binary.NativeEndian.PutUint16(b[2:4], typ)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func TestXDPAttachedFromNested(t *testing.T) {
	attached := append(rtattr(xdpAttrProgID, []byte{7, 0, 0, 0}), rtattr(xdpAttrAttached, []byte{xdpAttachedDriver})...)
	if !xdpAttached(attached) {
		t.Error("attached program not detected")
	}
	if xdpAttached(rtattr(xdpAttrAttached, []byte{0})) {
		t.Error("XDP_ATTACHED_NONE reported as attached")
	}
	if xdpAttached([]byte{1, 2}) || xdpAttached(nil) {
		t.Error("truncated attributes reported as attached")
	}
}

func TestGatewaysAndResolvers(t *testing.T) {
	root := t.TempDir()
	hexGW := fmt.Sprintf("%08X", binary.NativeEndian.Uint32([]byte{192, 168, 0, 1}))
	writeFile(t, root, "proc/net/route", "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"eth0\t00000000\t"+hexGW+"\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"+
		"eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"+
		"eth1\t00000000\t"+hexGW+"\t0003\t0\t0\t200\t00000000\t0\t0\t0\n"+
		"eth9\t00000000\t0200A8C0\t0002\t0\t0\t10\t00000000\t0\t0\t0\n") // not RTF_UP
	writeFile(t, root, "proc/net/ipv6_route",
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n"+
			"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     ens5\n")
	want := []netip.Addr{netip.MustParseAddr("192.168.0.1"), netip.MustParseAddr("fe80::1")}
	if got := Gateways(root); !reflect.DeepEqual(got, want) {
		t.Errorf("gateways %v, want %v", got, want)
	}
	writeFile(t, root, "etc/resolv.conf", "# stub\nnameserver 127.0.0.53\noptions edns0\n")
	writeFile(t, root, "run/systemd/resolve/resolv.conf", "nameserver 192.0.2.53\nnameserver fe80::53%eth0\nnameserver bogus\n")
	want = []netip.Addr{netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("fe80::53")}
	if got := Resolvers(root); !reflect.DeepEqual(got, want) {
		t.Errorf("resolvers %v, want %v", got, want)
	}
	if Gateways(t.TempDir()) != nil || Resolvers(t.TempDir()) != nil {
		t.Error("empty root")
	}
}
