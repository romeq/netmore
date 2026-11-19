package scan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
)

func be16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }
func le16(b []byte) int { return int(binary.LittleEndian.Uint16(b)) }

func parseMySQL(data []byte) (Service, bool) {
	if len(data) < 10 {
		return Service{}, false
	}
	plen := int(data[0]) | int(data[1])<<8 | int(data[2])<<16
	if plen+4 > len(data)+64 || data[4] != 0x0a {
		return Service{}, false
	}
	end := bytes.IndexByte(data[5:], 0)
	if end <= 0 || end > 60 {
		return Service{}, false
	}
	ver := printable(data[5:5+end], 60)
	if !strings.ContainsAny(ver, "0123456789") {
		return Service{}, false
	}
	if i := strings.Index(ver, "-MariaDB"); i >= 0 {
		return Service{Name: "mysql", Product: "MariaDB", Version: strings.TrimPrefix(ver[:i], "5.5.5-")}, true
	}
	return Service{Name: "mysql", Product: "MySQL", Version: ver}, true
}

// parseRDP reads the X.224 Connection Confirm an RDP server sends in a TPKT
// (RFC 1006) and the security protocol it negotiated, which tells whether
// Network Level Authentication is enforced.
func parseRDP(data []byte) (Service, bool) {
	if len(data) < 11 || data[0] != 0x03 || data[1] != 0x00 || data[5]&0xf0 != 0xd0 {
		return Service{}, false
	}
	n := be16(data[2:4])
	if n < 11 || n > 1024 || int(data[4]) != n-5 {
		return Service{}, false
	}
	s := Service{Name: "ms-wbt-server", Product: "RDP"}
	if n >= 19 && len(data) >= 19 {
		code := binary.LittleEndian.Uint32(data[15:19])
		switch data[11] {
		case 0x02: // RDP_NEG_RSP
			s.Version = "(" + map[uint32]string{
				0: "standard RDP security",
				1: "TLS",
				2: "CredSSP/NLA",
				4: "RDSTLS",
				8: "CredSSP/NLA with early user authorization",
			}[code] + ")"
		case 0x03: // RDP_NEG_FAILURE
			s.Version = "(" + map[uint32]string{
				1: "server requires TLS",
				2: "server refuses TLS",
				3: "no server certificate",
				5: "server requires NLA",
				6: "server requires TLS with user authentication",
			}[code] + ")"
		}
		if s.Version == "()" {
			s.Version = fmt.Sprintf("(negotiation code %d)", code)
		}
	}
	return s, true
}

// parseSMB recognises SMB1 and SMB2 replies inside a NetBIOS session
// message. The port keeps its own name (netbios-ssn or microsoft-ds).
func parseSMB(data []byte) (Service, bool) {
	if len(data) < 8 || data[0] != 0x00 {
		return Service{}, false
	}
	switch string(data[4:8]) {
	case "\xfeSMB":
		s := Service{Product: "SMB"}
		// Negotiate response: 64-byte header, StructureSize 65, dialect.
		if len(data) >= 74 && le16(data[68:70]) == 65 {
			s.Version = "(dialect " + smb2Dialect(le16(data[72:74])) + ")"
		}
		return s, true
	case "\xffSMB":
		s := Service{Product: "SMB", Version: "(SMBv1)"}
		if len(data) >= 13 && data[8] == 0x72 && binary.LittleEndian.Uint32(data[9:13]) == 0 {
			s.Version = "(SMBv1 enabled)"
		}
		return s, true
	}
	return Service{}, false
}

func smb2Dialect(d int) string {
	switch d {
	case 0x0202:
		return "2.0.2"
	case 0x0210:
		return "2.1"
	case 0x0300:
		return "3.0"
	case 0x0302:
		return "3.0.2"
	case 0x0311:
		return "3.1.1"
	case 0x02ff:
		return "2.x multi-protocol"
	}
	return fmt.Sprintf("0x%04x", d)
}

var pgProtocol = regexp.MustCompile(`server supports ([\d.]+) to ([\d.]+)`)

// parsePostgres reads the ErrorResponse PostgreSQL sends to a startup
// packet it rejects, such as nmap's probes.
func parsePostgres(data []byte) (Service, bool) {
	if len(data) < 12 || data[0] != 'E' || data[5] != 'S' {
		return Service{}, false
	}
	n := int(binary.BigEndian.Uint32(data[1:5]))
	if n < 8 || n > 4096 {
		return Service{}, false
	}
	body := data[5:min(len(data), 1+n)]
	fields := map[byte]string{}
	for len(body) > 1 && body[0] != 0 {
		end := bytes.IndexByte(body[1:], 0)
		if end < 0 {
			break
		}
		fields[body[0]] = string(body[1 : 1+end])
		body = body[end+2:]
	}
	if len(fields['C']) != 5 || fields['M'] == "" || fields['S'] == "" {
		return Service{}, false
	}
	s := Service{Name: "postgresql", Product: "PostgreSQL DB"}
	if m := pgProtocol.FindStringSubmatch(fields['M']); m != nil {
		if m[1] == m[2] {
			s.Version = "(protocol " + m[1] + ")"
		} else {
			s.Version = "(protocol " + m[1] + "-" + m[2] + ")"
		}
	}
	return s, true
}

// parseMongo recognises an OP_REPLY or OP_MSG answer carrying the fields of
// hello/isMaster/serverStatus, or a MongoDB error document.
func parseMongo(data []byte) (Service, bool) {
	if len(data) < 21 {
		return Service{}, false
	}
	n := binary.LittleEndian.Uint32(data[0:4])
	op := binary.LittleEndian.Uint32(data[12:16])
	if n < 21 || n > 48<<20 || (op != 1 && op != 2013) || binary.LittleEndian.Uint32(data[8:12]) == 0 {
		return Service{}, false
	}
	for _, k := range []string{"ismaster", "isWritablePrimary", "maxWireVersion", "version", "errmsg"} {
		if bytes.Contains(data, []byte(k+"\x00")) {
			return Service{Name: "mongodb", Product: "MongoDB", Version: bsonString(data, "version")}, true
		}
	}
	return Service{}, false
}

// bsonString finds a top-level-looking string element by name.
func bsonString(data []byte, key string) string {
	needle := []byte("\x02" + key + "\x00")
	i := bytes.Index(data, needle)
	if i < 0 {
		return ""
	}
	j := i + len(needle)
	if j+4 > len(data) {
		return ""
	}
	n := int(binary.LittleEndian.Uint32(data[j:]))
	if n <= 1 || n > 64 || j+4+n > len(data) {
		return ""
	}
	return printable(data[j+4:j+4+n-1], 64)
}

// amqpHeaderVersion reads the protocol header a broker answers with when it
// does not support the client's: "AMQP" id major minor revision.
func amqpHeaderVersion(data []byte) string {
	if data[5] == 1 && data[6] == 0 {
		return "1.0"
	}
	return fmt.Sprintf("%d-%d-%d", data[5], data[6], data[7])
}

// parseAMQPStart reads Connection.Start (a method frame on channel 0, class
// 10 method 10), whose server-properties name the broker and its version.
func parseAMQPStart(data []byte) (Service, bool) {
	if len(data) < 13 || data[0] != 1 || data[1] != 0 || data[2] != 0 || !bytes.Equal(data[7:11], []byte{0, 10, 0, 10}) {
		return Service{}, false
	}
	s := Service{Name: "amqp", Product: "AMQP", Version: fmt.Sprintf("%d-%d", data[11], data[12])}
	if p := amqpProperty(data, "product"); p != "" {
		s.Product, s.Version = p, amqpProperty(data, "version")
	}
	return s, true
}

func amqpProperty(data []byte, key string) string {
	needle := append([]byte{byte(len(key))}, key...)
	needle = append(needle, 'S')
	i := bytes.Index(data, needle)
	if i < 0 {
		return ""
	}
	j := i + len(needle)
	if j+4 > len(data) {
		return ""
	}
	n := int(binary.BigEndian.Uint32(data[j:]))
	if n <= 0 || n > 80 || j+4+n > len(data) {
		return ""
	}
	return printable(data[j+4:j+4+n], 80)
}

// parseMQTT reads a CONNACK. Its return code says whether the broker took
// the scanner's (usually anonymous) connection.
func parseMQTT(data []byte) (Service, bool) {
	if len(data) < 4 || data[0] != 0x20 || data[1] < 2 || data[1] > 64 || len(data) < 2+int(data[1]) || data[2] > 1 {
		return Service{}, false
	}
	reason, ok := map[byte]string{
		0x00: "connection accepted",
		0x01: "unacceptable protocol version",
		0x02: "identifier rejected",
		0x03: "server unavailable",
		0x04: "bad user name or password",
		0x05: "not authorized",
		0x84: "unsupported protocol version",
		0x86: "bad user name or password",
		0x87: "not authorized",
	}[data[3]]
	if !ok {
		reason = fmt.Sprintf("CONNACK code %d", data[3])
	}
	return Service{Name: "mqtt", Product: "MQTT broker", Version: "(" + reason + ")"}, true
}

// parseX11 reads the connection setup reply to a little-endian request such
// as nmap's X11Probe: status, then protocol version 11.0.
func parseX11(data []byte) (Service, bool) {
	if len(data) < 8 || data[0] > 2 || le16(data[2:4]) != 11 || le16(data[4:6]) != 0 {
		return Service{}, false
	}
	state := [...]string{"access denied", "open", "authentication required"}[data[0]]
	return Service{Name: "X11", Product: "X11", Version: "(" + state + ")"}, true
}

func parseDNSOverTCP(data []byte) (Service, bool) {
	if len(data) < 14 {
		return Service{}, false
	}
	n := be16(data[0:2])
	if n < 12 || n > 4096 {
		return Service{}, false
	}
	return parseDNS(data[2:min(len(data), 2+n)])
}

// parseDNS reads a DNS response. A TXT answer in the CHAOS class is the
// server's reply to version.bind, which names its software.
func parseDNS(msg []byte) (Service, bool) {
	if len(msg) < 12 {
		return Service{}, false
	}
	flags := be16(msg[2:4])
	qd, an := be16(msg[4:6]), be16(msg[6:8])
	if flags&0x8000 == 0 || (flags>>11)&0xf > 2 || qd != 1 || an > 32 {
		return Service{}, false
	}
	off := skipName(msg, 12)
	if off < 0 || off+4 > len(msg) {
		return Service{}, false
	}
	off += 4
	s := Service{Name: "domain"}
	for range an {
		if off = skipName(msg, off); off < 0 || off+10 > len(msg) {
			break
		}
		typ, class, rdlen := be16(msg[off:]), be16(msg[off+2:]), be16(msg[off+8:])
		off += 10
		if off+rdlen > len(msg) {
			break
		}
		if typ == 16 && class == 3 && rdlen > 1 {
			if l := int(msg[off]); l > 0 && 1+l <= rdlen {
				v := strings.TrimSpace(printable(msg[off+1:off+1+l], 80))
				if s.Product, s.Version = dnsSoftware(v); s.Product == "" {
					s.Raw = "version.bind: " + v
				}
			}
			break
		}
		off += rdlen
	}
	return s, true
}

func skipName(msg []byte, off int) int {
	for hops := 0; off < len(msg) && hops < 128; hops++ {
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1
		case l&0xc0 == 0xc0:
			if off+2 > len(msg) {
				return -1
			}
			return off + 2
		case l&0xc0 != 0:
			return -1
		default:
			off += 1 + l
		}
	}
	return -1
}

func dnsSoftware(v string) (product, version string) {
	l := strings.ToLower(v)
	switch {
	case strings.HasPrefix(l, "dnsmasq-"):
		return "dnsmasq", v[8:]
	case strings.HasPrefix(l, "unbound"):
		return "Unbound", strings.TrimSpace(v[7:])
	case strings.HasPrefix(l, "knot dns"):
		return "Knot DNS", strings.TrimSpace(v[8:])
	case strings.HasPrefix(l, "powerdns"):
		return splitProduct(v)
	case strings.HasPrefix(l, "nsd"):
		return "NLnet Labs NSD", strings.TrimSpace(strings.TrimLeft(v[3:], " -"))
	case v != "" && v[0] >= '0' && v[0] <= '9':
		return "ISC BIND", v
	}
	return "", ""
}

// ber walks BER/DER TLVs (SNMP, LDAP). With partial set, a value cut short
// by the capture limit is returned as far as it goes.
type ber struct {
	b       []byte
	partial bool
}

func (r *ber) next() (tag byte, val []byte, ok bool) {
	b := r.b
	if len(b) < 2 {
		return 0, nil, false
	}
	tag, n, off := b[0], int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k {
			return 0, nil, false
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		off += k
	}
	if off+n > len(b) {
		if !r.partial {
			return 0, nil, false
		}
		r.b = nil
		return tag, b[off:], true
	}
	r.b = b[off+n:]
	return tag, b[off : off+n], true
}

// parseLDAP recognises an LDAPMessage carrying a bind, search or extended
// response.
func parseLDAP(data []byte) (Service, bool) {
	r := ber{b: data, partial: true}
	tag, msg, ok := r.next()
	if !ok || tag != 0x30 {
		return Service{}, false
	}
	m := ber{b: msg, partial: true}
	if tag, id, ok := m.next(); !ok || tag != 0x02 || len(id) == 0 || len(id) > 4 {
		return Service{}, false
	}
	tag, _, ok = m.next()
	if !ok || (tag != 0x61 && tag != 0x64 && tag != 0x65 && tag != 0x78) {
		return Service{}, false
	}
	if bytes.Contains(data, []byte("forestFunctionality")) || bytes.Contains(data, []byte("domainFunctionality")) {
		return Service{Name: "ldap", Product: "Microsoft Windows Active Directory LDAP"}, true
	}
	return Service{Name: "ldap", Raw: "LDAP"}, true
}

func parseTLS(data []byte) Service {
	if data[0] == 0x15 {
		return Service{Name: "ssl", Raw: "TLS alert"}
	}
	if v := tlsServerHelloVersion(data); v != 0 {
		switch v {
		case 0x0300:
			return Service{Name: "ssl", Product: "SSL", Version: "3.0"}
		case 0x0301, 0x0302, 0x0303, 0x0304:
			return Service{Name: "ssl", Product: "TLS", Version: fmt.Sprintf("1.%d", v-0x0301)}
		}
	}
	return Service{Name: "ssl", Raw: "TLS handshake"}
}

// tlsServerHelloVersion reads the negotiated version from a ServerHello,
// preferring the supported_versions extension that TLS 1.3 uses.
func tlsServerHelloVersion(data []byte) int {
	// record header (5), handshake header (4), version (2), random (32)
	if len(data) < 44 || data[5] != 0x02 {
		return 0
	}
	v := be16(data[9:11])
	off := 43
	off += 1 + int(data[off]) // session id
	off += 3                  // cipher suite, compression method
	if off+2 > len(data) {
		return v
	}
	end := min(off+2+be16(data[off:]), len(data))
	for off += 2; off+4 <= end; {
		typ, l := be16(data[off:]), be16(data[off+2:])
		if typ == 0x002b && l == 2 && off+6 <= end {
			return be16(data[off+4:])
		}
		off += 4 + l
	}
	return v
}

// snmpVendors maps the IANA enterprise number at the start of an SNMPv3
// engine ID to the implementation.
var snmpVendors = map[uint32]string{
	9: "Cisco", 11: "HP", 311: "Microsoft", 674: "Dell", 1991: "Brocade", 2011: "Huawei",
	2636: "Juniper", 3375: "F5", 4526: "Netgear", 6876: "VMware", 8072: "net-snmp",
	12356: "Fortinet", 14988: "MikroTik", 25506: "H3C", 30065: "Arista", 41112: "Ubiquiti",
}

// parseSNMP reads an SNMP response datagram: for v1/v2c the community that
// worked and the first returned string (nmap asks for sysName), for v3 the
// vendor encoded in the engine ID of the discovery report.
func parseSNMP(data []byte) (Service, bool) {
	r := ber{b: data}
	tag, msg, ok := r.next()
	if !ok || tag != 0x30 || len(r.b) != 0 {
		return Service{}, false
	}
	m := ber{b: msg}
	tag, v, ok := m.next()
	if !ok || tag != 0x02 || len(v) != 1 {
		return Service{}, false
	}
	switch v[0] {
	case 0, 1:
		tag, community, ok := m.next()
		if !ok || tag != 0x04 {
			return Service{}, false
		}
		tag, pdu, ok := m.next()
		if !ok || tag != 0xa2 {
			return Service{}, false
		}
		s := Service{Name: "snmp", Product: [...]string{"SNMPv1 server", "SNMPv2c server"}[v[0]], Version: "(community " + printable(community, 32) + ")"}
		if val := snmpFirstString(pdu); val != "" {
			s.Version += " " + val
		}
		return s, true
	case 3:
		if tag, _, ok := m.next(); !ok || tag != 0x30 {
			return Service{}, false
		}
		tag, sec, ok := m.next()
		if !ok || tag != 0x04 {
			return Service{}, false
		}
		s := Service{Name: "snmp", Product: "SNMPv3 server"}
		sp := ber{b: sec}
		if tag, usm, ok := sp.next(); ok && tag == 0x30 {
			u := ber{b: usm}
			if tag, eid, ok := u.next(); ok && tag == 0x04 && len(eid) >= 4 {
				if vendor := snmpVendors[binary.BigEndian.Uint32(eid)&0x7fffffff]; vendor != "" {
					s.Product = vendor + " SNMPv3 server"
				}
			}
		}
		return s, true
	}
	return Service{}, false
}

func snmpFirstString(pdu []byte) string {
	p := ber{b: pdu}
	for range 3 { // request-id, error-status, error-index
		if tag, _, ok := p.next(); !ok || tag != 0x02 {
			return ""
		}
	}
	tag, list, ok := p.next()
	if !ok || tag != 0x30 {
		return ""
	}
	l := ber{b: list}
	tag, vb, ok := l.next()
	if !ok || tag != 0x30 {
		return ""
	}
	x := ber{b: vb}
	if tag, _, ok := x.next(); !ok || tag != 0x06 {
		return ""
	}
	tag, val, ok := x.next()
	if !ok || tag != 0x04 {
		return ""
	}
	return strings.TrimSpace(printable(val, 80))
}

var ntpdVersion = regexp.MustCompile(`version="(\S+) ([\d.]+\w*)`)

// parseNTP reads a server (mode 4) or symmetric (mode 2) reply, or a mode 6
// control reply, which names the daemon.
func parseNTP(data []byte) (Service, bool) {
	if len(data) < 12 {
		return Service{}, false
	}
	vn, mode := data[0]>>3&7, data[0]&7
	if vn < 1 || vn > 4 {
		return Service{}, false
	}
	switch {
	case mode == 6 && data[1]&0x80 != 0:
		s := Service{Name: "ntp", Product: "NTP", Version: fmt.Sprintf("v%d", vn)}
		if m := ntpdVersion.FindSubmatch(data[12:]); m != nil {
			s.Product, s.Version = printable(m[1], 40), printable(m[2], 40)
		}
		return s, true
	case (mode == 4 || mode == 2) && len(data) >= 48:
		state := "secondary server"
		switch stratum := data[1]; {
		case stratum == 1:
			state = "primary server"
		case stratum == 0 || stratum >= 16:
			state = "unsynchronized"
		}
		return Service{Name: "ntp", Product: "NTP", Version: fmt.Sprintf("v%d (%s)", vn, state)}, true
	}
	return Service{}, false
}
