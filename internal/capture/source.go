package capture

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/gopacket/gopacket/pcapgo"

	"netmore/internal/packet"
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

type Live struct {
	handle *pcap.Handle
	name   string
}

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
	return &Live{handle: h, name: o.Interface}, nil
}

func (l *Live) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return l.handle.ReadPacketData()
}
func (l *Live) LinkType() layers.LinkType { return l.handle.LinkType() }
func (l *Live) Close()                    { l.handle.Close() }
func (l *Live) Name() string              { return l.name }

func (l *Live) Stats() (received, dropped int) {
	s, err := l.handle.Stats()
	if err != nil {
		return 0, 0
	}
	return s.PacketsReceived, s.PacketsDropped + s.PacketsIfDropped
}

// DefaultInterface picks the first up, non-loopback device with an address.
func DefaultInterface() (string, error) {
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return "", err
	}
	for _, d := range devs {
		if d.Flags&0x1 != 0 {
			continue
		}
		if len(d.Addresses) > 0 {
			return d.Name, nil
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
	br := bufio.NewReaderSize(f, 1<<20)
	magic, err := br.Peek(4)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var src Source
	if magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a {
		src, err = pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
	} else {
		src, err = pcapgo.NewReader(br)
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &File{f: f, src: src}, nil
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
