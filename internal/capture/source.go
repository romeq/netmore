package capture

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/romeq/netmore/internal/hostnet"
	"github.com/romeq/netmore/internal/packet"
)

type Source interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
}

type LiveOptions struct {
	Interface   string
	Snaplen     int
	Promiscuous bool
	BPF         string
	BufferSize  int
}

// Live captures on one interface. A pcap handle is not safe for concurrent
// use, and gopacket's Stats hands the C handle to libpcap without a lock,
// also after Close has freed it (a crash Go cannot recover). So only the
// goroutine that reads, and then closes, the handle touches it; it refreshes
// the kernel's counters for Stats as it goes.
type Live struct {
	h        pcapHandle
	name     string
	statsAt  time.Time
	received atomic.Int64
	dropped  atomic.Int64
}

// pcapHandle is the part of *pcap.Handle that Live uses.
type pcapHandle interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
	Stats() (*pcap.Stats, error)
	Close()
}

const statsEvery = 5 * time.Second

func OpenLive(o LiveOptions) (*Live, error) {
	in, err := pcap.NewInactiveHandle(o.Interface)
	if err != nil {
		return nil, err
	}
	defer in.CleanUp()
	if err := in.SetSnapLen(o.Snaplen); err != nil {
		return nil, err
	}
	if err := in.SetPromisc(o.Promiscuous); err != nil {
		return nil, err
	}
	if err := in.SetTimeout(500 * time.Millisecond); err != nil {
		return nil, err
	}
	_ = in.SetImmediateMode(true)
	if o.BufferSize > 0 {
		_ = in.SetBufferSize(o.BufferSize)
	}
	h, err := in.Activate()
	if err != nil {
		return nil, fmt.Errorf("activate %s: %w", o.Interface, err)
	}
	if o.BPF != "" {
		if err := h.SetBPFFilter(o.BPF); err != nil {
			h.Close()
			return nil, fmt.Errorf("bpf %q: %w", o.BPF, err)
		}
	}
	return &Live{h: h, name: o.Interface}, nil
}

// ReadPacketData, LinkType and Close must be called from one goroutine.
func (l *Live) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	data, ci, err := l.h.ReadPacketData()
	at := ci.Timestamp
	if err != nil {
		at = time.Now()
	}
	if at.Sub(l.statsAt) >= statsEvery || at.Before(l.statsAt) {
		l.statsAt = at
		if s, err := l.h.Stats(); err == nil {
			l.received.Store(int64(s.PacketsReceived))
			l.dropped.Store(int64(s.PacketsDropped + s.PacketsIfDropped))
		}
	}
	return data, ci, err
}
func (l *Live) LinkType() layers.LinkType { return l.h.LinkType() }
func (l *Live) Close()                    { l.h.Close() }
func (l *Live) Name() string              { return l.name }

// Stats returns the kernel's counters as of the last refresh; it is safe to
// call from any goroutine, also after Close.
func (l *Live) Stats() (received, dropped int) {
	return int(l.received.Load()), int(l.dropped.Load())
}

// DefaultInterface picks the interface the host's own traffic uses: the one
// carrying the default route (preferring a physical one over a VPN), else
// the first up, non-loopback device with an address that does not belong to
// a container runtime, CNI or bridge (docker0, cni0, kube-ipvs0, ...).
func DefaultInterface() (string, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return "", err
	}
	return pickInterface(hostnet.DefaultRouteInterfaces("/"), devs)
}

func pickInterface(routes []string, devs []pcap.Interface) (string, error) {
	listed := func(name string) bool {
		return slices.ContainsFunc(devs, func(d pcap.Interface) bool { return d.Name == name })
	}
	for _, vpnOK := range []bool{false, true} {
		for _, r := range routes {
			if listed(r) && !hostnet.IsVirtual(r) && (vpnOK || !hostnet.IsVPN(r)) {
				return r, nil
			}
		}
	}
	for _, virtualOK := range []bool{false, true} {
		for _, d := range devs {
			if d.Flags&0x1 != 0 || len(d.Addresses) == 0 {
				continue
			}
			if virtualOK || (!hostnet.IsVirtual(d.Name) && !hostnet.IsVPN(d.Name)) {
				return d.Name, nil
			}
		}
	}
	return "", errors.New("no capture interface with an address found; set interfaces in the config")
}

type File struct {
	f   *os.File
	src Source
}

// OpenFile opens a pcap or pcapng file without libpcap.
func OpenFile(path string) (*File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	src, err := readerOf(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &File{f: f, src: src}, nil
}

// readerOf reads pcap or pcapng from r, by its magic number.
func readerOf(r io.Reader) (Source, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, err
	}
	if magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a {
		return pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
	}
	return pcapgo.NewReader(br)
}

func (f *File) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return f.src.ReadPacketData()
}
func (f *File) LinkType() layers.LinkType { return f.src.LinkType() }
func (f *File) Close()                    { f.f.Close() }

type Counters struct {
	Packets atomic.Uint64
	Decoded atomic.Uint64
	Dropped atomic.Uint64
}

// Run reads from src until EOF or ctx is done. When blocking is false
// (live capture) packets are dropped rather than stalling the kernel buffer.
func Run(ctx context.Context, src Source, maxPayload int, out chan<- *packet.Packet, blocking bool, c *Counters) error {
	dec := NewDecoder(src.LinkType(), maxPayload)
	for {
		if ctx.Err() != nil {
			return nil
		}
		data, ci, err := src.ReadPacketData()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				continue
			}
			var ne pcap.NextError
			if errors.As(err, &ne) && ne == pcap.NextErrorTimeoutExpired {
				continue
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		if c != nil {
			c.Packets.Add(1)
		}
		p, ok := dec.Decode(data, ci.Timestamp)
		if !ok {
			continue
		}
		if c != nil {
			c.Decoded.Add(1)
		}
		if blocking {
			select {
			case out <- p:
			case <-ctx.Done():
				return nil
			}
			continue
		}
		select {
		case out <- p:
		default:
			if c != nil {
				c.Dropped.Add(1)
			}
		}
	}
}
