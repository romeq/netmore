package scan

import (
	"bytes"

	"github.com/romeq/netmore/internal/packet"
)

// Probe shapes below come from Nmap's documented behaviour (nmap.org/book,
// "TCP/IP Fingerprinting Methods Supported by Nmap" and nmap-service-probes).

func nmapWindow(w uint16) bool {
	return w == 1024 || w == 2048 || w == 3072 || w == 4096
}

// isNmapSYN matches the raw SYN nmap builds for -sS and -PS: a 1-4K window
// and a lone MSS 1460 option.
func isNmapSYN(t *packet.TCP) bool {
	if !nmapWindow(t.Window) || len(t.Options) != 1 {
		return false
	}
	mss, ok := t.MSS()
	return ok && mss == 1460
}

// isRawSYNACK matches a SYN-ACK a scanner built (nmap's SYN shape, or no
// options at all) rather than a TCP stack answering a SYN, which always
// sends its MSS.
func isRawSYNACK(t *packet.TCP) bool {
	return len(t.Options) == 0 || isNmapSYN(t)
}

func isNmapBareProbe(t *packet.TCP) bool {
	return nmapWindow(t.Window) && len(t.Options) == 0
}

const zmapIPID = 54321

// osProbeTCP identifies the TCP probes of nmap's second-generation OS
// detection (-O): the six SEQ probes, ECN, and T2-T7. None carries data.
func osProbeTCP(p *packet.Packet) string {
	if len(p.Payload) > 0 {
		return ""
	}
	t := p.TCP
	fl := t.Flags
	mss, hasMSS := t.MSS()
	_, hasTS := t.TSval()
	switch {
	case fl == packet.SYN && hasTS:
		switch t.Window {
		case 1:
			return "SEQ1"
		case 63:
			return "SEQ2"
		case 4:
			if len(t.Options) > 0 && t.Options[0].Kind == packet.OptTimestamp {
				return "SEQ3"
			}
			return "SEQ4"
		case 16:
			return "SEQ5"
		case 512:
			if hasMSS && mss == 265 {
				return "SEQ6"
			}
		case 31337:
			return "T5"
		}
	case fl == packet.SYN && t.Window == 31337:
		return "T5"
	case fl == packet.SYN|packet.ECE|packet.CWR && t.Window == 3 && t.Urgent == 0xF7F5:
		return "ECN"
	case fl == 0 && t.Window == 128:
		return "T2"
	case fl == packet.SYN|packet.FIN|packet.URG|packet.PSH && t.Window == 256:
		return "T3"
	case fl == packet.ACK && t.Window == 1024 && hasMSS && mss == 265:
		return "T4"
	case fl == packet.ACK && t.Window == 32768:
		return "T6"
	case fl == packet.FIN|packet.PSH|packet.URG && t.Window == 65535:
		return "T7"
	}
	return ""
}

func allBytes(b []byte, v byte) bool {
	for _, c := range b {
		if c != v {
			return false
		}
	}
	return true
}

func osProbeICMP(p *packet.Packet) string {
	if p.ICMP == nil {
		return ""
	}
	switch {
	case p.ICMP.Code == 9:
		return "IE1"
	case p.TOS == 4 && len(p.Payload) == 150 && allBytes(p.Payload, 0):
		return "IE2"
	}
	return ""
}

func osProbeUDP(p *packet.Packet) string {
	if len(p.Payload) == 300 && allBytes(p.Payload, 'C') {
		return "U1"
	}
	if p.IPID == 0x1042 && len(p.Payload) > 0 && allBytes(p.Payload, 'C') {
		return "U1"
	}
	return ""
}

var osProbeOrder = []string{"SEQ1", "SEQ2", "SEQ3", "SEQ4", "SEQ5", "SEQ6", "IE1", "IE2", "ECN", "T2", "T3", "T4", "T5", "T6", "T7", "U1"}

type payloadMatch struct {
	name   string
	script bool
	match  func([]byte) bool
}

func exact(s string) func([]byte) bool {
	return func(b []byte) bool { return string(b) == s }
}
func prefix(s string) func([]byte) bool {
	return func(b []byte) bool { return bytes.HasPrefix(b, []byte(s)) }
}
func contains(s string) func([]byte) bool {
	return func(b []byte) bool { return bytes.Contains(b, []byte(s)) }
}

// clientSignatures recognise payloads nmap's version detection (-sV) and the
// Nmap Scripting Engine (-sC / --script) send once a connection is open.
var clientSignatures = []payloadMatch{
	{name: "GetRequest", match: exact("GET / HTTP/1.0\r\n\r\n")},
	{name: "HTTPOptions", match: exact("OPTIONS / HTTP/1.0\r\n\r\n")},
	{name: "RTSPRequest", match: exact("OPTIONS / RTSP/1.0\r\n\r\n")},
	{name: "FourOhFourRequest", match: prefix("GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0")},
	{name: "GenericLines", match: exact("\r\n\r\n")},
	{name: "Help", match: exact("HELP\r\n")},
	{name: "SIPOptions", match: prefix("OPTIONS sip:nm SIP/2.0")},
	{name: "TerminalServerCookie", match: contains("Cookie: mstshash=nmap")},
	{name: "LPDString", match: exact("\x01default\n")},
	{name: "RPCCheck", match: prefix("\x80\x00\x00\x28\x72\xfe\x1d\x13")},
	{name: "X11Probe", match: prefix("l\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00")},
	{name: "DNSVersionBindReqTCP", match: contains("\x07version\x04bind")},
	{name: "NSE http User-Agent", script: true, match: contains("Nmap Scripting Engine")},
	{name: "NSE http 404 probe", script: true, match: func(b []byte) bool {
		return bytes.Contains(b, []byte("nmaplowercheck")) || bytes.Contains(b, []byte("NmapUpperCheck"))
	}},
	{name: "NSE ssh client", script: true, match: func(b []byte) bool {
		return bytes.HasPrefix(b, []byte("SSH-")) && bytes.Contains(firstLine(b), []byte("Nmap"))
	}},
}

func firstLine(b []byte) []byte {
	if i := bytes.IndexAny(b, "\r\n"); i >= 0 {
		return b[:i]
	}
	return b
}

var httpMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("OPTIONS "), []byte("PUT "), []byte("DELETE "), []byte("PROPFIND "), []byte("TRACE "), []byte("CONNECT ")}

func httpRequestLine(b []byte) string {
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			l := firstLine(b)
			l = bytes.TrimSuffix(l, []byte(" HTTP/1.0"))
			l = bytes.TrimSuffix(l, []byte(" HTTP/1.1"))
			return printable(l, 120)
		}
	}
	return ""
}

func printable(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		} else {
			out = append(out, '.')
		}
	}
	return string(out)
}

func isTraceroutePort(p uint16) bool { return p >= 33434 && p <= 33534 }
