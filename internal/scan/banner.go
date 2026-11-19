package scan

import (
	"bytes"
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

func (s Service) score() int {
	switch {
	case s.Product != "":
		return 2
	case s.Raw != "":
		return 1
	}
	return 0
}

func parseBanner(data []byte) Service {
	if len(data) == 0 {
		return Service{}
	}
	switch {
	case bytes.HasPrefix(data, []byte("SSH-")):
		return parseSSH(data)
	case bytes.HasPrefix(data, []byte("HTTP/")):
		return parseHTTP(data)
	case bytes.HasPrefix(data, []byte("RTSP/")):
		return Service{Name: "rtsp", Raw: printable(firstLine(data), 80)}
	case bytes.HasPrefix(data, []byte("220")):
		line := strings.TrimSpace(strings.TrimLeft(printable(firstLine(data), 120)[3:], " -"))
		up := strings.ToUpper(line)
		name := "ftp"
		if strings.Contains(up, "SMTP") || strings.Contains(up, "POSTFIX") || strings.Contains(up, "EXIM") {
			name = "smtp"
		}
		return Service{Name: name, Raw: line}
	case bytes.HasPrefix(data, []byte("+OK")):
		return Service{Name: "pop3", Raw: strings.TrimSpace(printable(firstLine(data[3:]), 100))}
	case bytes.HasPrefix(data, []byte("* OK")):
		return Service{Name: "imap", Raw: strings.TrimSpace(printable(firstLine(data[4:]), 100))}
	case bytes.HasPrefix(data, []byte("RFB ")):
		return Service{Name: "vnc", Product: "VNC", Version: "(protocol " + strings.TrimSpace(printable(firstLine(data[4:]), 12)) + ")"}
	case bytes.HasPrefix(data, []byte("-ERR")) || bytes.HasPrefix(data, []byte("-NOAUTH")) || bytes.HasPrefix(data, []byte("-DENIED")):
		return Service{Name: "redis", Product: "Redis key-value store"}
	case len(data) > 5 && data[0] == 0x16 && data[1] == 0x03:
		return Service{Name: "ssl", Raw: "TLS handshake"}
	}
	if s, ok := parseMySQL(data); ok {
		return s
	}
	line := strings.TrimSpace(printable(firstLine(data), 80))
	if strings.Count(line, ".") > len(line)/2 {
		return Service{}
	}
	return Service{Raw: line}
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

func parseHTTP(data []byte) Service {
	s := Service{Name: "http"}
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			break
		}
		k, v, ok := bytes.Cut(line, []byte(":"))
		if !ok || !strings.EqualFold(string(k), "server") {
			continue
		}
		server := strings.TrimSpace(printable(v, 100))
		prod, ver, _ := strings.Cut(server, "/")
		s.Product = prod
		s.Version = ver
		return s
	}
	s.Raw = printable(firstLine(data), 60)
	return s
}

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
