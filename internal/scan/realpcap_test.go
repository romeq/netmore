package scan_test

import (
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/capture"
	"github.com/romeq/netmore/internal/scan"
)

// The fixtures in testdata are real nmap 7.95 scans captured on the target
// (192.168.155.2); the matching nmap output is next to each capture.
var target = netip.MustParseAddr("192.168.155.2")

func reconstruct(t *testing.T, name string) *scan.Report {
	t.Helper()
	src, err := capture.OpenFile("testdata/" + name + ".pcap")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	var finals []*scan.Report
	tr := scan.NewTracker(scan.Config{}, func(a netip.Addr) bool { return a == target }, nil, func(r *scan.Report) {
		if r.Final {
			finals = append(finals, r)
		}
	})
	dec := capture.NewDecoder(src.LinkType(), 2048)
	var last time.Time
	for {
		data, ci, err := src.ReadPacketData()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if p, ok := dec.Decode(data, ci.Timestamp); ok {
			tr.Handle(p)
			if p.Time.Sub(last) >= time.Second {
				tr.Tick(p.Time)
				last = p.Time
			}
		}
	}
	tr.Flush()
	if len(finals) != 1 {
		t.Fatalf("%s: %d reports, want 1", name, len(finals))
	}
	return finals[0]
}

func port(r *scan.Report, n uint16, proto string) scan.PortResult {
	for _, p := range r.Targets[0].Ports {
		if p.Port == n && p.Proto == proto {
			return p
		}
	}
	return scan.PortResult{}
}

func TestRealNmapScans(t *testing.T) {
	cases := []struct {
		name    string
		command string
		states  map[string]int
		check   func(t *testing.T, r *scan.Report)
	}{
		{"nmap_syn_sv_os", "nmap -sS -sV -O 192.168.155.2", map[string]int{"open": 2, "closed": 998}, func(t *testing.T, r *scan.Report) {
			if v := port(r, 22, "tcp").Version; v != "OpenSSH 9.7 (protocol 2.0)" {
				t.Errorf("22/tcp version %q", v)
			}
			if v := port(r, 80, "tcp").Version; v != "nginx" {
				t.Errorf("80/tcp version %q", v)
			}
			if o := r.OSDetection; o == nil || len(o.Sent) != 16 || len(o.Answered) != 14 {
				t.Errorf("os %+v", o)
			}
			if r.DefaultScripts || r.Tool != "nmap" || r.Path.Hops != 0 {
				t.Errorf("scripts=%v tool=%s path=%+v", r.DefaultScripts, r.Tool, r.Path)
			}
		}},
		{"nmap_udp", "", map[string]int{"open|filtered": 12, "closed": 13}, func(t *testing.T, r *scan.Report) {
			if !strings.HasPrefix(r.Command, "nmap -sU -p 53,67-69,") {
				t.Errorf("command %q", r.Command)
			}
			if p := port(r, 68, "udp"); p.State != "closed" || p.Reason != "port-unreach" {
				t.Errorf("68/udp %+v", p)
			}
		}},
		{"nmap_fin", "nmap -sF -p 1-200 192.168.155.2", map[string]int{"open|filtered": 2, "closed": 198}, nil},
		{"nmap_xmas", "nmap -sX -p 1-100 192.168.155.2", map[string]int{"open|filtered": 2, "closed": 98}, nil},
		{"nmap_ack", "nmap -sA -p 1-100 192.168.155.2", map[string]int{"unfiltered": 100}, func(t *testing.T, r *scan.Report) {
			if !strings.Contains(r.Output, "All 100 scanned ports on 192.168.155.2 are in ignored states.") {
				t.Errorf("output:\n%s", r.Output)
			}
		}},
		{"nmap_connect_sc", "nmap -sT -sC -p 1-1024 192.168.155.2", map[string]int{"open": 2, "closed": 1022}, func(t *testing.T, r *scan.Report) {
			if !r.DefaultScripts || len(r.ClientIdents) == 0 {
				t.Errorf("scripts=%v idents=%v", r.DefaultScripts, r.ClientIdents)
			}
			if p := port(r, 25, "tcp"); p.Port != 0 {
				t.Errorf("closed port listed: %+v", p)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := reconstruct(t, c.name)
			if c.command != "" && r.Command != c.command {
				t.Errorf("command %q, want %q", r.Command, c.command)
			}
			for st, n := range c.states {
				if got := r.Count(st); got != n {
					t.Errorf("%s: %d, want %d", st, got, n)
				}
			}
			if got, want := len(r.Targets[0].States), len(c.states); got != want {
				t.Errorf("states %v, want only %v", r.Targets[0].States, c.states)
			}
			// Version scans and connect scans complete handshakes; raw FIN,
			// Xmas, ACK and UDP probes prove nothing about their source.
			if want := c.name == "nmap_syn_sv_os" || c.name == "nmap_connect_sc"; r.Handshake != want {
				t.Errorf("handshake %v, want %v", r.Handshake, want)
			}
			if c.check != nil {
				c.check(t, r)
			}
		})
	}
}

func TestTargetedPorts(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"nmap_fin", "1-200"},
		{"nmap_xmas", "1-100"},
		{"nmap_syn_sv_os", "top 1000"},
	} {
		if got := reconstruct(t, tc.name).Ports; got != tc.want {
			t.Errorf("%s: Ports = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := reconstruct(t, "nmap_udp").Ports; !strings.HasPrefix(got, "udp 53,67-69,") {
		t.Errorf("nmap_udp: Ports = %q, want prefix %q", got, "udp 53,67-69,")
	}
}
