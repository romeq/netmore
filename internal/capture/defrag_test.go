package capture

import (
	"encoding/binary"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"github.com/romeq/netmore/internal/packet"
)

func synDatagram(t *testing.T, v6 bool) []byte {
	mss := []layers.TCPOption{{OptionType: layers.TCPOptionKindMSS, OptionLength: 4, OptionData: []byte{0x05, 0xb4}}}
	tcp := &layers.TCP{SrcPort: 41000, DstPort: 22, SYN: true, Seq: 77, Window: 1024, Options: mss}
	if v6 {
		ip := &layers.IPv6{Version: 6, HopLimit: 50, NextHeader: layers.IPProtocolTCP, SrcIP: net.ParseIP("2001:db8::23"), DstIP: net.ParseIP("2001:db8::5")}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		return serialize(t, ip, tcp)
	}
	ip := &layers.IPv4{Version: 4, TTL: 50, Id: 4321, Protocol: layers.IPProtocolTCP, SrcIP: ipA, DstIP: ipB}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	return serialize(t, ip, tcp)
}

// fragments splits an IPv4 or IPv6 datagram the way nmap -f does: size
// payload bytes per fragment.
func fragments(dg []byte, size int) [][]byte {
	v6 := dg[0]>>4 == 6
	hl := int(dg[0]&0x0f) * 4
	if v6 {
		hl = 40
	}
	var out [][]byte
	for off := hl; off < len(dg); off += size {
		end := min(off+size, len(dg))
		more := end < len(dg)
		fo := uint16(off-hl) / 8
		var b []byte
		if v6 {
			fo <<= 3
			if more {
				fo |= 1
			}
			b = append(append([]byte(nil), dg[:40]...), dg[6], 0, 0, 0, 0, 0, 0x12, 0x34)
			binary.BigEndian.PutUint16(b[42:44], fo)
			b[6] = 44
			b = append(b, dg[off:end]...)
			binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
		} else {
			if more {
				fo |= 0x2000
			}
			b = append(append([]byte(nil), dg[:hl]...), dg[off:end]...)
			binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
			binary.BigEndian.PutUint16(b[6:8], fo)
		}
		out = append(out, b)
	}
	return out
}

// decodeAll decodes frames at 1s intervals from t0 and returns the packets.
func decodeAll(d *Decoder, start time.Time, frames ...[]byte) []*packet.Packet {
	var out []*packet.Packet
	for i, f := range frames {
		if p, ok := d.Decode(f, start.Add(time.Duration(i)*time.Second)); ok {
			out = append(out, p)
		}
	}
	return out
}

func TestReassembleFragments(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		frags := fragments(synDatagram(t, v6), 8)
		if len(frags) != 3 {
			t.Fatalf("v6=%v: %d fragments", v6, len(frags))
		}
		reversed := slices.Clone(frags)
		slices.Reverse(reversed)
		for name, order := range map[string][][]byte{
			"in order":   frags,
			"reversed":   reversed,
			"duplicates": {frags[0], frags[1], frags[0], frags[1], frags[2]},
		} {
			got := decodeAll(NewDecoder(layers.LinkTypeRaw, 512), time.Unix(100, 0), order...)
			if len(got) != 1 {
				t.Fatalf("v6=%v %s: %d packets", v6, name, len(got))
			}
			p := got[0]
			if mss, ok := p.TCP.MSS(); !ok || mss != 1460 || p.TCP.Flags != packet.SYN || p.DstPort != 22 || p.TTL != 50 || !p.Fragmented {
				t.Errorf("v6=%v %s: %+v %+v", v6, name, p, p.TCP)
			}
		}
	}
}

func TestFragmentsTheHostDrops(t *testing.T) {
	frags := fragments(synDatagram(t, false), 8)
	start := time.Unix(100, 0)
	overlap := slices.Clone(frags[0])
	overlap = append(overlap, frags[1][20:]...)
	binary.BigEndian.PutUint16(overlap[2:4], uint16(len(overlap)))
	// [0,16) after [0,8) and [16,24): part of it is new, so it overlaps.
	if got := decodeAll(NewDecoder(layers.LinkTypeRaw, 512), start, frags[0], frags[2], overlap, frags[1]); len(got) != 0 {
		t.Errorf("overlap: %d packets", len(got))
	}
	d := NewDecoder(layers.LinkTypeRaw, 512)
	if _, ok := d.Decode(frags[0], start); ok {
		t.Fatal("decoded a first fragment")
	}
	if got := decodeAll(d, start.Add(31*time.Second), frags[1], frags[2]); len(got) != 0 {
		t.Errorf("after the timeout: %d packets", len(got))
	}
}

func TestFragmentQueuesAreBounded(t *testing.T) {
	d := NewDecoder(layers.LinkTypeRaw, 512)
	first := fragments(synDatagram(t, false), 8)[0]
	for i := range 5 * maxFragQueues {
		binary.BigEndian.PutUint16(first[4:6], uint16(i))
		d.Decode(first, time.Unix(100, 0))
	}
	if len(d.frags.queues) > maxFragQueues || len(d.frags.order) > 2*maxFragQueues {
		t.Fatalf("%d datagrams, %d in order", len(d.frags.queues), len(d.frags.order))
	}
	// A datagram started last still completes.
	rest := fragments(synDatagram(t, false), 8)
	binary.BigEndian.PutUint16(rest[1][4:6], uint16(5*maxFragQueues-1))
	binary.BigEndian.PutUint16(rest[2][4:6], uint16(5*maxFragQueues-1))
	if got := decodeAll(d, time.Unix(101, 0), rest[1], rest[2]); len(got) != 1 {
		t.Errorf("%d packets", len(got))
	}
}
