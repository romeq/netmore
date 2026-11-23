package packet

import "testing"

func TestICMPKind(t *testing.T) {
	for _, tc := range []struct {
		proto      uint8
		typ, code  uint8
		want       ICMPKind
		wantReason string
	}{
		{ProtoICMP, 8, 0, EchoRequest, ""},
		{ProtoICMP, 0, 0, EchoReply, ""},
		{ProtoICMP, 13, 0, TimestampRequest, ""},
		{ProtoICMP, 14, 0, TimestampReply, ""},
		{ProtoICMP, 17, 0, MaskRequest, ""},
		{ProtoICMP, 18, 0, MaskReply, ""},
		{ProtoICMP, 11, 0, TimeExceeded, ""},
		{ProtoICMP, 3, 0, Unreachable, "net-unreach"},
		{ProtoICMP, 3, 1, Unreachable, "host-unreach"},
		{ProtoICMP, 3, 2, ProtoUnreach, "proto-unreach"},
		{ProtoICMP, 3, 3, PortUnreach, "port-unreach"},
		{ProtoICMP, 3, 9, Unreachable, "net-prohibited"},
		{ProtoICMP, 3, 10, Unreachable, "host-prohibited"},
		{ProtoICMP, 3, 13, Unreachable, "admin-prohibited"},
		{ProtoICMP, 3, 4, Unreachable, "unreach"},
		{ProtoICMP, 5, 0, ICMPOther, ""},

		{ProtoICMPv6, 128, 0, EchoRequest, ""},
		{ProtoICMPv6, 129, 0, EchoReply, ""},
		{ProtoICMPv6, 3, 0, TimeExceeded, ""},
		{ProtoICMPv6, 1, 0, Unreachable, "net-unreach"},
		{ProtoICMPv6, 1, 1, Unreachable, "admin-prohibited"},
		{ProtoICMPv6, 1, 3, Unreachable, "host-unreach"},
		{ProtoICMPv6, 1, 4, PortUnreach, "port-unreach"},
		{ProtoICMPv6, 1, 2, Unreachable, "unreach"},
		// Parameter problem, unrecognised next header: IPv6's protocol unreachable.
		{ProtoICMPv6, 4, 1, ProtoUnreach, "proto-unreach"},
		{ProtoICMPv6, 4, 0, ICMPOther, ""},
		{ProtoICMPv6, 135, 0, ICMPOther, ""},
	} {
		p := &Packet{Proto: tc.proto, ICMP: &ICMP{Type: tc.typ, Code: tc.code}}
		if got := p.ICMPKind(); got != tc.want {
			t.Errorf("proto %d type %d code %d: kind %d, want %d", tc.proto, tc.typ, tc.code, got, tc.want)
		}
		if got := p.UnreachReason(); tc.wantReason != "" && got != tc.wantReason {
			t.Errorf("proto %d type %d code %d: reason %q, want %q", tc.proto, tc.typ, tc.code, got, tc.wantReason)
		}
	}
	p := &Packet{Proto: ProtoTCP}
	if p.ICMPKind() != ICMPOther || p.UnreachReason() != "unknown" {
		t.Errorf("non-ICMP packet: kind %d reason %q", p.ICMPKind(), p.UnreachReason())
	}
}

func TestTCPOptions(t *testing.T) {
	tcp := &TCP{Options: []Option{
		{Kind: OptMSS, Data: []byte{0x05, 0xb4}},
		{Kind: OptNOP},
		{Kind: OptTimestamp, Data: []byte{0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0}},
	}}
	if mss, ok := tcp.MSS(); !ok || mss != 1460 {
		t.Errorf("MSS = %d, %v", mss, ok)
	}
	if ts, ok := tcp.TSval(); !ok || ts != 0x01020304 {
		t.Errorf("TSval = %#x, %v", ts, ok)
	}
	if !tcp.StackOptions() {
		t.Error("timestamp option not reported as an OS stack option")
	}

	// Options cut short by a malformed header carry too few bytes.
	short := &TCP{Options: []Option{{Kind: OptMSS, Data: []byte{0x05}}, {Kind: OptTimestamp, Data: []byte{1, 2, 3}}}}
	if _, ok := short.MSS(); ok {
		t.Error("1-byte MSS accepted")
	}
	if _, ok := short.TSval(); ok {
		t.Error("3-byte timestamp accepted")
	}

	raw := &TCP{Options: []Option{{Kind: OptMSS, Data: []byte{0x05, 0xb4}}}}
	if raw.StackOptions() {
		t.Error("MSS alone, as raw-packet scanners send it, reported as an OS stack option")
	}
	if _, ok := raw.TSval(); ok {
		t.Error("missing timestamp option found")
	}
}
