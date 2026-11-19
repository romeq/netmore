package scan

import (
	"bytes"
	"regexp"
	"strings"
)

// Service is what an attacker could learn from the bytes this host sent back
// on an open port.
type Service struct {
	Name    string `json:"name,omitempty"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	Raw     string `json:"raw,omitempty"`
}

func (s Service) String() string {
	if s.Product != "" {
		return strings.TrimSpace(s.Product + " " + s.Version)
	}
	return s.Raw
}

// score ranks how much a parse disclosed, so a later, more revealing answer
// on the same port (an INFO reply after a NOAUTH error) replaces it.
func (s Service) score() int {
	switch {
	case s.Product != "" && s.Version != "":
		return 3
	case s.Product != "":
		return 2
	case s.Raw != "":
		return 1
	}
	return 0
}

// parseBanner interprets the bytes a host sent on a TCP connection.
func parseBanner(data []byte) Service {
	if len(data) == 0 {
		return Service{}
	}
	switch {
	case bytes.HasPrefix(data, []byte("SSH-")):
		return parseSSH(data)
	case bytes.HasPrefix(data, []byte("HTTP/")):
		return parseHeaders(data, "http", "server")
	case bytes.HasPrefix(data, []byte("RTSP/")):
		return parseHeaders(data, "rtsp", "server")
	case bytes.HasPrefix(data, []byte("SIP/2.0")):
		return parseHeaders(data, "sip", "server", "user-agent")
	case bytes.HasPrefix(data, []byte("220")):
		return parse220(data)
	case bytes.HasPrefix(data, []byte("+OK")):
		return greeting("pop3", data[3:], pop3Products)
	case bytes.HasPrefix(data, []byte("* OK")):
		return greeting("imap", data[4:], imapProducts)
	case bytes.HasPrefix(data, []byte("* PREAUTH")):
		return greeting("imap", data[9:], imapProducts)
	case bytes.HasPrefix(data, []byte("RFB ")):
		return Service{Name: "vnc", Product: "VNC", Version: "(protocol " + strings.TrimSpace(printable(firstLine(data[4:]), 12)) + ")"}
	case bytes.Contains(data, []byte("redis_version:")):
		return parseRedisInfo(data)
	case bytes.HasPrefix(data, []byte("-ERR")) || bytes.HasPrefix(data, []byte("-NOAUTH")) || bytes.HasPrefix(data, []byte("-DENIED")):
		return Service{Name: "redis", Product: "Redis key-value store"}
	case bytes.HasPrefix(data, []byte("VERSION ")) || bytes.HasPrefix(data, []byte("STAT pid ")):
		if s, ok := parseMemcached(data); ok {
			return s
		}
	case bytes.HasPrefix(data, []byte("AMQP")) && len(data) >= 8:
		return Service{Name: "amqp", Product: "AMQP", Version: amqpHeaderVersion(data)}
	case len(data) >= 3 && data[0] == iac && data[1] >= telnetWill && data[1] <= telnetDont:
		return parseTelnet(data)
	case len(data) > 5 && (data[0] == 0x16 || data[0] == 0x15) && data[1] == 0x03:
		return parseTLS(data)
	}
	for _, parse := range binaryParsers {
		if s, ok := parse(data); ok {
			return s
		}
	}
	if s, ok := parseTextProtocol(data); ok {
		return s
	}
	line := strings.TrimSpace(printable(firstLine(data), 80))
	if strings.Count(line, ".") > len(line)/2 {
		return Service{}
	}
	return Service{Raw: line}
}

// binaryParsers recognise length-prefixed binary protocols. Each checks
// framing strictly, since they run on arbitrary bytes.
var binaryParsers = []func([]byte) (Service, bool){
	parseMySQL,
	parseRDP,
	parseSMB,
	parsePostgres,
	parseMongo,
	parseAMQPStart,
	parseMQTT,
	parseX11,
	parseDNSOverTCP,
	parseLDAP,
}

// parseUDPBanner interprets a UDP reply to a probe on port.
func parseUDPBanner(port uint16, data []byte) Service {
	if len(data) == 0 {
		return Service{}
	}
	if s, ok := parseDNS(data); ok {
		return s
	}
	if s, ok := parseSNMP(data); ok {
		return s
	}
	if port == 123 {
		if s, ok := parseNTP(data); ok {
			return s
		}
	}
	switch {
	case bytes.HasPrefix(data, []byte("SIP/2.0")):
		return parseHeaders(data, "sip", "server", "user-agent")
	case bytes.HasPrefix(data, []byte("HTTP/")):
		// SSDP answers M-SEARCH over HTTPU; keep the port's own name (upnp).
		s := parseHeaders(data, "", "server")
		if s.Product == "" {
			s.Raw = ""
		}
		return s
	}
	return Service{}
}

func parseSSH(data []byte) Service {
	line := string(firstLine(data))
	parts := strings.SplitN(line, "-", 3)
	if len(parts) < 3 {
		return Service{Name: "ssh", Raw: printable([]byte(line), 80)}
	}
	proto := parts[1]
	soft, comment, _ := strings.Cut(parts[2], " ")
	prod, ver, _ := strings.Cut(soft, "_")
	s := Service{Name: "ssh", Product: printable([]byte(prod), 40)}
	v := printable([]byte(ver), 40)
	if comment != "" {
		v = strings.TrimSpace(v + " " + printable([]byte(comment), 60))
	}
	s.Version = strings.TrimSpace(v + " (protocol " + proto + ")")
	return s
}

// parseHeaders reads product and version from the first of keys found in
// an HTTP-style header block (HTTP, RTSP, SIP).
func parseHeaders(data []byte, name string, keys ...string) Service {
	s := Service{Name: name}
	head, _, _ := bytes.Cut(data, []byte("\r\n\r\n"))
	lines := bytes.Split(head, []byte("\n"))
	for _, key := range keys {
		for _, line := range lines[1:] {
			k, v, ok := bytes.Cut(bytes.TrimRight(line, "\r"), []byte(":"))
			if !ok || !strings.EqualFold(string(bytes.TrimSpace(k)), key) {
				continue
			}
			s.Product, s.Version = serverProduct(strings.TrimSpace(printable(v, 100)))
			if s.Product != "" {
				return s
			}
		}
	}
	s.Raw = printable(firstLine(data), 60)
	return s
}

// serverProduct reads a Server/User-Agent value. UPnP stacks announce
// "OS/version UPnP/1.0 product/version"; the product is the part after UPnP.
func serverProduct(v string) (product, version string) {
	if i := strings.Index(v, " UPnP/"); i > 0 {
		if j := strings.IndexByte(v[i+1:], ' '); j > 0 {
			product, version = splitProduct(strings.TrimSpace(v[i+2+j:]))
			if product != "" {
				return product, strings.TrimSpace(version + " (" + v[:i+1+j] + ")")
			}
		}
	}
	return splitProduct(v)
}

var versionToken = regexp.MustCompile(`^v?\d[\w.\-+~]*$`)

// splitProduct separates "nginx/1.24.0 (Ubuntu)" or "Asterisk PBX 20.5.0"
// into product and version.
func splitProduct(s string) (product, version string) {
	if p, v, ok := strings.Cut(s, "/"); ok && p != "" && (!strings.Contains(p, " ") || v != "" && v[0] >= '0' && v[0] <= '9') {
		return p, v
	}
	if i := strings.LastIndexByte(s, ' '); i > 0 && versionToken.MatchString(s[i+1:]) {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// productRule maps a greeting to the daemon that sends it. The first
// capture group, when present and matched, is the version.
type productRule struct {
	re      *regexp.Regexp
	product string
}

func rules(pairs ...string) []productRule {
	out := make([]productRule, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, productRule{regexp.MustCompile(pairs[i]), pairs[i+1]})
	}
	return out
}

var (
	ftpProducts = rules(
		`(?i)\bvsFTPd ([\d.]+\w*)`, "vsftpd",
		`(?i)\bProFTPD(?: ([\d.]+\w*))?`, "ProFTPD",
		`(?i)\bPure-FTPd\b`, "Pure-FTPd",
		`(?i)\bFileZilla Server(?: version)?(?: ([\d.]+\w*))?`, "FileZilla ftpd",
		`(?i)\bMicrosoft FTP Service\b`, "Microsoft ftpd",
		`(?i)\bwu-([\d.]+)`, "WU-FTPD",
		`(?i)\bBftpd ([\d.]+)`, "Bftpd",
	)
	smtpProducts = rules(
		`(?i)\bESMTP Postfix\b`, "Postfix smtpd",
		`(?i)\bExim ([\d.]+)`, "Exim smtpd",
		`(?i)\bSendmail ([\d.]+[\w.]*)`, "Sendmail",
		`(?i)\bMicrosoft ESMTP MAIL Service\b`, "Microsoft Exchange smtpd",
		`(?i)\bOpenSMTPD\b`, "OpenSMTPD",
		`(?i)\bHaraka(?:/([\d.]+))?`, "Haraka smtpd",
		`(?i)\bqmail\b`, "qmail smtpd",
	)
	pop3Products = rules(
		`(?i)\bDovecot\b`, "Dovecot pop3d",
		`(?i)\bCourier\b`, "Courier pop3d",
		`(?i)\bCyrus POP3(?: v?([\d.]+))?`, "Cyrus pop3d",
		`(?i)\bMicrosoft Exchange\b`, "Microsoft Exchange pop3d",
	)
	imapProducts = rules(
		`(?i)\bDovecot\b`, "Dovecot imapd",
		`(?i)\bCourier-IMAP\b`, "Courier Imapd",
		`(?i)\bCyrus IMAP(?: v?([\d.]+))?`, "Cyrus imapd",
		`(?i)\bMicrosoft Exchange\b`, "Microsoft Exchange imapd",
		`(?i)\bZimbra\b`, "Zimbra imapd",
	)
	distroHint = regexp.MustCompile(`\((Ubuntu|Debian|Raspbian|CentOS|Red Hat|Fedora|FreeBSD|Alpine|Gentoo|SUSE)[^)]*\)`)
)

func matchProduct(text string, table []productRule) (product, version string, ok bool) {
	for _, r := range table {
		m := r.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		if len(m) > 1 {
			version = strings.TrimRight(m[1], ".")
		}
		if d := distroHint.FindString(text); d != "" {
			version = strings.TrimSpace(version + " " + d)
		}
		return r.product, version, true
	}
	return "", "", false
}

// greetingText is the printable text of the first few lines of a greeting,
// which is where multi-line FTP and SMTP banners name their software.
func greetingText(data []byte) string {
	lines := bytes.SplitN(data, []byte("\n"), 5)
	if len(lines) > 4 {
		lines = lines[:4]
	}
	for i, l := range lines {
		lines[i] = bytes.TrimRight(l, "\r")
	}
	return printable(bytes.Join(lines, []byte(" ")), 400)
}

func greeting(name string, rest []byte, table []productRule) Service {
	if p, v, ok := matchProduct(greetingText(rest), table); ok {
		return Service{Name: name, Product: p, Version: v}
	}
	return Service{Name: name, Raw: strings.TrimSpace(printable(firstLine(rest), 100))}
}

func parse220(data []byte) Service {
	line := strings.TrimSpace(strings.TrimLeft(printable(firstLine(data), 120)[3:], " -"))
	text := greetingText(data)
	if p, v, ok := matchProduct(text, smtpProducts); ok {
		return Service{Name: "smtp", Product: p, Version: v}
	}
	up := strings.ToUpper(line)
	if strings.Contains(up, "SMTP") || strings.Contains(up, "MAIL SERVICE") {
		return Service{Name: "smtp", Raw: line}
	}
	if p, v, ok := matchProduct(text, ftpProducts); ok {
		return Service{Name: "ftp", Product: p, Version: v}
	}
	return Service{Name: "ftp", Raw: line}
}

func parseRedisInfo(data []byte) Service {
	field := func(key string) string {
		i := bytes.Index(data, []byte("\n"+key+":"))
		if i < 0 {
			return ""
		}
		return strings.TrimSpace(printable(firstLine(data[i+len(key)+2:]), 40))
	}
	if v := field("valkey_version"); v != "" {
		return Service{Name: "redis", Product: "Valkey", Version: v}
	}
	s := Service{Name: "redis", Product: "Redis key-value store", Version: field("redis_version")}
	if mode := field("redis_mode"); mode != "" && mode != "standalone" {
		s.Version = strings.TrimSpace(s.Version + " (" + mode + ")")
	}
	return s
}

func parseMemcached(data []byte) (Service, bool) {
	v := ""
	if bytes.HasPrefix(data, []byte("VERSION ")) {
		v = strings.TrimSpace(printable(firstLine(data[8:]), 40))
	} else if i := bytes.Index(data, []byte("STAT version ")); i >= 0 {
		v = strings.TrimSpace(printable(firstLine(data[i+13:]), 40))
	} else {
		return Service{Name: "memcached", Product: "Memcached"}, true
	}
	if v == "" || v[0] < '0' || v[0] > '9' {
		return Service{}, false
	}
	return Service{Name: "memcached", Product: "Memcached", Version: v}, true
}

// Telnet option negotiation (RFC 854).
const (
	iac        = 0xff
	telnetSE   = 0xf0
	telnetSB   = 0xfa
	telnetWill = 0xfb
	telnetDont = 0xfe
)

// parseTelnet strips option negotiation and keeps the first line of text
// the server printed, usually an OS banner or login prompt.
func parseTelnet(data []byte) Service {
	var text []byte
	for i := 0; i < len(data); i++ {
		if data[i] != iac {
			text = append(text, data[i])
			continue
		}
		if i+1 >= len(data) {
			break
		}
		switch cmd := data[i+1]; {
		case cmd == iac:
			i++
		case cmd >= telnetWill && cmd <= telnetDont:
			i += 2
		case cmd == telnetSB:
			end := bytes.Index(data[i:], []byte{iac, telnetSE})
			if end < 0 {
				i = len(data)
			} else {
				i += end + 1
			}
		default:
			i++
		}
	}
	for line := range bytes.SplitSeq(text, []byte("\n")) {
		if l := strings.TrimSpace(printable(bytes.TrimRight(line, "\r\x00"), 80)); strings.Trim(l, ".") != "" {
			return Service{Name: "telnet", Raw: l}
		}
	}
	return Service{Name: "telnet", Raw: "option negotiation"}
}

var (
	xmppFrom = regexp.MustCompile(`\bfrom=['"]([^'"]{1,80})['"]`)
	ircLine  = regexp.MustCompile(`^(?::\S+ (?:NOTICE|\d{3}) |NOTICE AUTH :|ERROR :Closing Link)`)
)

// parseTextProtocol recognises line-based protocols that greet without a
// fixed prefix.
func parseTextProtocol(data []byte) (Service, bool) {
	switch {
	case bytes.Contains(data, []byte("<stream:stream")) || bytes.Contains(data, []byte("<stream:error")):
		name := "xmpp-client"
		if bytes.Contains(data, []byte("jabber:server")) {
			name = "xmpp-server"
		}
		raw := "XMPP stream"
		if m := xmppFrom.FindSubmatch(data); m != nil {
			raw += " from " + printable(m[1], 80)
		}
		return Service{Name: name, Raw: raw}, true
	case ircLine.Match(data):
		return Service{Name: "irc", Raw: strings.TrimSpace(printable(firstLine(data), 80))}, true
	}
	return Service{}, false
}
