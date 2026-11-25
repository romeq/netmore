package capture

import (
	"encoding/binary"
	"slices"
	"time"
)

// The host's stack answers a fragmented datagram once it has every piece,
// so probes split into fragments (nmap -f, --mtu), none of which holds a
// whole TCP header, are reassembled the same way: only complete datagrams
// count, an exact or contained duplicate is ignored, and a fragment that
// overlaps part of another discards the datagram, as Linux does (RFC 5722
// for IPv6). Sources can be spoofed, so what is held is bounded.
const (
	maxFragQueues = 1024
	// Linux's ipfrag_time and ip6frag_time defaults.
	fragTimeout4 = 30 * time.Second
	fragTimeout6 = 60 * time.Second
	fragUnits    = 65536 / 8
)

type fragKey struct {
	src, dst [16]byte
	id       uint32
	proto    uint8 // IPv4 only; IPv6 fragments of one datagram share the ID
	v6       bool
}

// fragment is one fragment as read from the wire.
type fragment struct {
	key    fragKey
	offset int    // in bytes
	length int    // payload bytes the header claims
	more   bool   // more fragments follow
	data   []byte // the captured part of the payload, at most length bytes
	// head is the header to rebuild the datagram with: the IPv4 header, or
	// the IPv6 header and extension headers before the fragment header.
	head    []byte
	nextPos int   // IPv6: where in head the next-header byte to rewrite is
	next    uint8 // IPv6: the protocol after the fragment header
}

type piece struct {
	off  int
	data []byte
}

type fragQueue struct {
	key      fragKey
	deadline time.Time
	done     bool
	head     []byte
	nextPos  int
	next     uint8
	total    int // payload length, once the last fragment arrived; else -1
	maxEnd   int
	units    [fragUnits / 8]byte // 8-byte units received
	got      int
	pieces   []piece // captured bytes that fall in the first keep bytes
}

type defrag struct {
	keep   int // payload bytes kept per datagram; the decoder truncates the rest
	queues map[fragKey]*fragQueue
	order  []*fragQueue // by creation, for expiry and eviction
}

func newDefrag(keep int) *defrag {
	return &defrag{keep: keep, queues: map[fragKey]*fragQueue{}}
}

// add takes one fragment and returns the reassembled datagram once it is
// complete, else nil.
func (d *defrag) add(f fragment, now time.Time) []byte {
	d.expire(now)
	q := d.queues[f.key]
	if f.length <= 0 {
		d.discard(q)
		return nil
	}
	if f.more && f.length%8 != 0 {
		if f.key.v6 {
			return nil // Linux drops it and answers with a parameter problem
		}
		f.length -= f.length % 8 // Linux trims it
		f.data = f.data[:min(len(f.data), f.length)]
		if f.length == 0 {
			d.discard(q)
			return nil
		}
	}
	end := f.offset + f.length
	if end+len(f.head)-headFixed(f.key.v6) > 65535 {
		d.discard(q)
		return nil
	}
	if q == nil {
		q = d.create(f.key, now)
	}
	switch {
	case !f.more && (q.total >= 0 && q.total != end || end < q.maxEnd):
		d.discard(q)
		return nil
	case f.more && q.total >= 0 && end > q.total:
		d.discard(q)
		return nil
	}
	first, last := f.offset/8, (end+7)/8
	have := 0
	for u := first; u < last; u++ {
		if q.units[u/8]&(1<<(u%8)) != 0 {
			have++
		}
	}
	switch {
	case have == last-first:
		return nil // a duplicate
	case have > 0:
		d.discard(q)
		return nil
	}
	for u := first; u < last; u++ {
		q.units[u/8] |= 1 << (u % 8)
	}
	q.got += last - first
	q.maxEnd = max(q.maxEnd, end)
	if !f.more {
		q.total = end
	}
	if f.offset == 0 {
		q.head = append([]byte(nil), f.head...)
		q.nextPos, q.next = f.nextPos, f.next
	}
	if f.offset < d.keep && len(f.data) > 0 {
		b := f.data[:min(len(f.data), d.keep-f.offset)]
		q.pieces = append(q.pieces, piece{f.offset, append([]byte(nil), b...)})
	}
	if q.total < 0 || q.got != (q.total+7)/8 || q.head == nil {
		return nil
	}
	d.discard(q)
	return q.datagram()
}

func headFixed(v6 bool) int {
	if v6 {
		return 40
	}
	return 0
}

func (d *defrag) create(k fragKey, now time.Time) *fragQueue {
	if len(d.queues) >= maxFragQueues {
		for _, q := range d.order {
			if !q.done {
				d.discard(q)
				break
			}
		}
	}
	timeout := fragTimeout4
	if k.v6 {
		timeout = fragTimeout6
	}
	q := &fragQueue{key: k, deadline: now.Add(timeout), total: -1}
	d.queues[k] = q
	if len(d.order) >= 2*maxFragQueues {
		d.order = slices.DeleteFunc(d.order, func(q *fragQueue) bool { return q.done })
	}
	d.order = append(d.order, q)
	return q
}

func (d *defrag) discard(q *fragQueue) {
	if q != nil && !q.done {
		q.done = true
		delete(d.queues, q.key)
	}
}

func (d *defrag) expire(now time.Time) {
	n := 0
	for n < len(d.order) && (d.order[n].done || !now.Before(d.order[n].deadline)) {
		d.discard(d.order[n])
		n++
	}
	d.order = d.order[n:]
}

// datagram rebuilds the datagram from the first fragment's header and the
// captured bytes from offset 0 up to the first one missing.
func (q *fragQueue) datagram() []byte {
	slices.SortFunc(q.pieces, func(a, b piece) int { return a.off - b.off })
	out := append([]byte(nil), q.head...)
	pos := 0
	for _, p := range q.pieces {
		if p.off > pos {
			break
		}
		if e := p.off + len(p.data); e > pos {
			out = append(out, p.data[pos-p.off:]...)
			pos = e
		}
	}
	if q.key.v6 {
		binary.BigEndian.PutUint16(out[4:6], uint16(len(q.head)-40+q.total))
		out[q.nextPos] = q.next
	} else {
		binary.BigEndian.PutUint16(out[2:4], uint16(len(q.head)+q.total))
		binary.BigEndian.PutUint16(out[6:8], 0)
	}
	return out
}

// fragmentOf reads the fragment in an IPv4 or IPv6 datagram. ok is false
// for anything that is not a fragment, including an IPv6 atomic fragment
// (offset 0, no more fragments), which the decoder reads as it is.
func fragmentOf(b []byte) (f fragment, ok bool) {
	if len(b) < 20 {
		return f, false
	}
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:4]))
		fo := binary.BigEndian.Uint16(b[6:8])
		if ihl < 20 || len(b) < ihl || total < ihl || fo&0x3fff == 0 {
			return f, false
		}
		f.key.proto = b[9]
		copy(f.key.src[:], b[12:16])
		copy(f.key.dst[:], b[16:20])
		f.key.id = uint32(binary.BigEndian.Uint16(b[4:6]))
		f.offset, f.more = int(fo&0x1fff)*8, fo&0x2000 != 0
		f.length = total - ihl
		f.data = b[ihl:min(len(b), total)]
		f.head = b[:ihl]
		return f, true
	case 6:
		if len(b) < 40 {
			return f, false
		}
		end := 40 + int(binary.BigEndian.Uint16(b[4:6]))
		next, nextPos, off := b[6], 6, 40
		for range 8 {
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if len(b) < off+8 {
					return f, false
				}
				nextPos, next = off, b[off]
				off += (int(b[off+1]) + 1) * 8
				continue
			case 44:
				if len(b) < off+8 || end < off+8 {
					return f, false
				}
				fo := binary.BigEndian.Uint16(b[off+2 : off+4])
				if fo&0xfff9 == 0 {
					return f, false
				}
				f.key.v6 = true
				copy(f.key.src[:], b[8:24])
				copy(f.key.dst[:], b[24:40])
				f.key.id = binary.BigEndian.Uint32(b[off+4 : off+8])
				f.offset, f.more = int(fo>>3)*8, fo&1 != 0
				f.length = end - (off + 8)
				f.data = b[off+8 : min(len(b), end)]
				f.head, f.nextPos, f.next = b[:off], nextPos, b[off]
				return f, true
			}
			return f, false
		}
	}
	return f, false
}
