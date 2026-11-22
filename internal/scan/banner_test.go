package scan

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/packet"
)

// tlv encodes one BER element with a short or long length.
func tlv(tag byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}
	n := len(body)
	switch {
	case n < 0x80:
		return append([]byte{tag, byte(n)}, body...)
	case n < 0x100:
		return append([]byte{tag, 0x81, byte(n)}, body...)
	}
	return append([]byte{tag, 0x82, byte(n >> 8), byte(n)}, body...)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func be16b(v int) []byte { return []byte{byte(v >> 8), byte(v)} }
func be32b(v int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }
func le32b(v int) []byte { return binary.LittleEndian.AppendUint32(nil, uint32(v)) }

func pgError(fields ...string) []byte {
	var body []byte
	for _, f := range fields {
		body = append(append(body, f...), 0)
	}
	body = append(body, 0)
	return cat([]byte("E"), be32b(len(body)+4), body)
}

func mongoReply(doc map[string]string) []byte {
	var elems []byte
	for k, v := range doc {
		elems = cat(elems, []byte{0x02}, []byte(k+"\x00"), le32b(len(v)+1), []byte(v+"\x00"))
	}
	elems = cat(elems, []byte{0x01}, []byte("ok\x00"), []byte{0, 0, 0, 0, 0, 0, 0xf0, 0x3f})
	bson := cat(le32b(len(elems)+5), elems, []byte{0})
	body := cat(le32b(8), make([]byte, 8), le32b(0), le32b(1), bson) // flags, cursor, from, returned
	return cat(le32b(16+len(body)), le32b(77), le32b(0x3a30), le32b(1), body)
}

func amqpStart(props ...string) []byte {
	var table []byte
	for i := 0; i+1 < len(props); i += 2 {
		table = cat(table, []byte{byte(len(props[i]))}, []byte(props[i]), []byte("S"), be32b(len(props[i+1])), []byte(props[i+1]))
	}
	payload := cat([]byte{0, 10, 0, 10, 0, 9}, be32b(len(table)), table, be32b(5), []byte("PLAIN"), be32b(5), []byte("en_US"))
	return cat([]byte{1, 0, 0}, be32b(len(payload)), payload, []byte{0xce})
}

func dnsVersionReply(version string) []byte {
	q := cat([]byte("\x07version\x04bind\x00"), be16b(16), be16b(3))
	txt := cat([]byte{byte(len(version))}, []byte(version))
	ans := cat([]byte{0xc0, 0x0c}, be16b(16), be16b(3), be32b(0), be16b(len(txt)), txt)
	return cat(be16b(6), be16b(0x8580), be16b(1), be16b(1), be16b(0), be16b(0), q, ans)
}

func serverHello(version int, exts ...[]byte) []byte {
	hs := cat(be16b(0x0303), make([]byte, 32), []byte{32}, make([]byte, 32), be16b(0x1301), []byte{0})
	if len(exts) > 0 {
		e := cat(exts...)
		hs = cat(hs, be16b(len(e)), e)
	}
	msg := cat([]byte{0x02, 0}, be16b(len(hs)), hs)
	if version != 0x0303 {
		copy(msg[4:6], be16b(version))
	}
	return cat([]byte{0x16, 0x03, 0x03}, be16b(len(msg)), msg)
}

func TestParseBanner(t *testing.T) {
	smb2 := cat([]byte{0, 0, 0, 0xf8}, []byte("\xfeSMB"), be16b(0x4000), make([]byte, 58), []byte{0x41, 0, 0x01, 0, 0x11, 0x03}, make([]byte, 20))
	smb1 := cat([]byte{0, 0, 0, 0x55}, []byte("\xffSMB\x72"), make([]byte, 40))
	for _, tc := range []struct {
		name string
		in   []byte
		svc  string
		want string
	}{
		// regressions of what was recognised before
		{"ssh", []byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"), "ssh", "OpenSSH 9.6p1 Ubuntu-3ubuntu13.5 (protocol 2.0)"},
		{"http", []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nContent-Length: 0\r\n\r\n"), "http", "nginx 1.24.0 (Ubuntu)"},
		{"http product with spaces", []byte("HTTP/1.0 200 OK\r\nServer: Oracle HTTP Server/12.2\r\n\r\n"), "http", "Oracle HTTP Server 12.2"},
		{"http no server", []byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"), "http", "HTTP/1.1 404 Not Found"},
		{"http upnp", []byte("HTTP/1.1 200 OK\r\nSERVER: Linux/5.15 UPnP/1.0 Portable SDK for UPnP devices/1.14.18\r\n\r\n"), "http", "Portable SDK for UPnP devices 1.14.18 (Linux/5.15 UPnP/1.0)"},
		{"mysql", append([]byte("\x4a\x00\x00\x00\x0a8.0.36-0ubuntu0.22.04.1\x00"), make([]byte, 40)...), "mysql", "MySQL 8.0.36-0ubuntu0.22.04.1"},
		{"mariadb", append([]byte("\x5b\x00\x00\x00\x0a5.5.5-10.11.6-MariaDB-0+deb12u1\x00"), make([]byte, 40)...), "mysql", "MariaDB 10.11.6"},
		{"vnc", []byte("RFB 003.008\n"), "vnc", "VNC (protocol 003.008)"},
		{"redis noauth", []byte("-NOAUTH Authentication required.\r\n"), "redis", "Redis key-value store"},

		// mail and file transfer greetings
		{"vsftpd", []byte("220 (vsFTPd 3.0.5)\r\n"), "ftp", "vsftpd 3.0.5"},
		{"proftpd", []byte("220 ProFTPD Server (Debian) [::ffff:10.0.0.5]\r\n"), "ftp", "ProFTPD (Debian)"},
		{"pure-ftpd", []byte("220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------\r\n220-You are user number 1 of 50 allowed.\r\n"), "ftp", "Pure-FTPd"},
		{"filezilla", []byte("220-FileZilla Server 1.8.0\r\n220 Please visit https://filezilla-project.org/\r\n"), "ftp", "FileZilla ftpd 1.8.0"},
		{"unknown ftp", []byte("220 Welcome to the archive\r\n"), "ftp", "Welcome to the archive"},
		{"postfix", []byte("220 mail.example.com ESMTP Postfix (Ubuntu)\r\n"), "smtp", "Postfix smtpd (Ubuntu)"},
		{"exim", []byte("220 mx.example.com ESMTP Exim 4.97 Tue, 19 Nov 2026 08:00:00 +0000\r\n"), "smtp", "Exim smtpd 4.97"},
		{"sendmail", []byte("220 mx.example.com ESMTP Sendmail 8.17.2/8.17.2; Tue, 19 Nov 2026 08:00:00 GMT\r\n"), "smtp", "Sendmail 8.17.2"},
		{"exchange", []byte("220 EX01.corp.example Microsoft ESMTP MAIL Service ready at Tue, 19 Nov 2026 08:00:00 +0000\r\n"), "smtp", "Microsoft Exchange smtpd"},
		{"generic smtp", []byte("220 smtp.example.com ESMTP ready\r\n"), "smtp", "smtp.example.com ESMTP ready"},
		{"dovecot imap", []byte("* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN] Dovecot (Ubuntu) ready.\r\n"), "imap", "Dovecot imapd (Ubuntu)"},
		{"cyrus imap", []byte("* OK [CAPABILITY IMAP4rev1] mail.example.com Cyrus IMAP 3.8.1 server ready\r\n"), "imap", "Cyrus imapd 3.8.1"},
		{"imap preauth", []byte("* PREAUTH IMAP4rev1 server logged in as root\r\n"), "imap", "IMAP4rev1 server logged in as root"},
		{"dovecot pop3", []byte("+OK Dovecot (Debian) ready.\r\n"), "pop3", "Dovecot pop3d (Debian)"},

		// key-value stores and databases
		{"redis info", []byte("$3500\r\n# Server\r\nredis_version:7.2.4\r\nredis_git_sha1:00000000\r\nredis_mode:standalone\r\n"), "redis", "Redis key-value store 7.2.4"},
		{"redis cluster", []byte("$3500\r\n# Server\r\nredis_version:7.2.4\r\nredis_mode:cluster\r\n"), "redis", "Redis key-value store 7.2.4 (cluster)"},
		{"valkey", []byte("$4000\r\n# Server\r\nredis_version:7.2.4\r\nserver_name:valkey\r\nvalkey_version:8.0.1\r\n"), "redis", "Valkey 8.0.1"},
		{"memcached version", []byte("VERSION 1.6.21\r\n"), "memcached", "Memcached 1.6.21"},
		{"memcached stats", []byte("STAT pid 1\r\nSTAT uptime 5\r\nSTAT time 1732003200\r\nSTAT version 1.6.9\r\n"), "memcached", "Memcached 1.6.9"},
		{"postgres", pgError("SFATAL", "VFATAL", "C0A000", "Munsupported frontend protocol 65363.19778: server supports 3.0 to 3.2", "Fpostmaster.c", "L2188", "RProcessStartupPacket"), "postgresql", "PostgreSQL DB (protocol 3.0-3.2)"},
		{"postgres localized", pgError("SSCHWERWIEGEND", "C28000", "Mkein pg_hba.conf-Eintrag"), "postgresql", "PostgreSQL DB"},
		{"mongodb", mongoReply(map[string]string{"version": "7.0.12", "gitVersion": "b6f7e7"}), "mongodb", "MongoDB 7.0.12"},

		// message brokers
		{"amqp header", []byte("AMQP\x00\x00\x09\x01"), "amqp", "AMQP 0-9-1"},
		{"amqp 1.0 header", []byte("AMQP\x00\x01\x00\x00"), "amqp", "AMQP 1.0"},
		{"rabbitmq", amqpStart("cluster_name", "rabbit@mq1", "product", "RabbitMQ", "version", "3.13.7"), "amqp", "RabbitMQ 3.13.7"},
		{"mqtt accepted", []byte{0x20, 0x02, 0x00, 0x00}, "mqtt", "MQTT broker (connection accepted)"},
		{"mqtt5 not authorized", []byte{0x20, 0x03, 0x00, 0x87, 0x00}, "mqtt", "MQTT broker (not authorized)"},

		// remote access and file sharing
		{"telnet negotiation only", []byte("\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27"), "telnet", "option negotiation"},
		{"telnet banner", []byte("\xff\xfb\x01\xff\xfb\x03\xff\xfa\x18\x01\xff\xf0Ubuntu 24.04.1 LTS\r\nweb1 login: "), "telnet", "Ubuntu 24.04.1 LTS"},
		{"rdp nla", []byte("\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x1f\x08\x00\x02\x00\x00\x00"), "ms-wbt-server", "RDP (CredSSP/NLA)"},
		{"rdp requires nla", []byte("\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x03\x00\x08\x00\x05\x00\x00\x00"), "ms-wbt-server", "RDP (server requires NLA)"},
		{"rdp legacy", []byte("\x03\x00\x00\x0b\x06\xd0\x00\x00\x12\x34\x00"), "ms-wbt-server", "RDP"},
		{"smb2", smb2, "", "SMB (dialect 3.1.1)"},
		{"smb1", smb1, "", "SMB (SMBv1 enabled)"},
		{"x11 denied", cat([]byte{0x00, 0x16, 0x0b, 0x00, 0x00, 0x00, 0x06, 0x00}, []byte("No protocol specified\n\x00\x00")), "X11", "X11 (access denied)"},
		{"x11 open", cat([]byte{0x01, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x20, 0x00}, make([]byte, 32)), "X11", "X11 (open)"},

		// directory, name and transport services
		{"bind version", cat(be16b(len(dnsVersionReply("9.18.28-1~deb12u2-Debian"))), dnsVersionReply("9.18.28-1~deb12u2-Debian")), "domain", "ISC BIND 9.18.28-1~deb12u2-Debian"},
		{"hidden dns version", cat(be16b(len(dnsVersionReply("none"))), dnsVersionReply("none")), "domain", "version.bind: none"},
		{"ldap bind", []byte("\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00"), "ldap", "LDAP"},
		{"active directory", cat(tlv(0x30, tlv(0x02, []byte{1}), tlv(0x64, tlv(0x04), tlv(0x30, tlv(0x30, tlv(0x04, []byte("forestFunctionality")), tlv(0x31, tlv(0x04, []byte("7")))))))), "ldap", "Microsoft Windows Active Directory LDAP"},
		{"tls 1.3", serverHello(0x0303, cat(be16b(0x0033), be16b(4), []byte{0, 0x1d, 0, 0}), cat(be16b(0x002b), be16b(2), be16b(0x0304))), "ssl", "TLS 1.3"},
		{"tls 1.2", serverHello(0x0303, cat(be16b(0xff01), be16b(1), []byte{0})), "ssl", "TLS 1.2"},
		{"tls 1.0 no extensions", serverHello(0x0301), "ssl", "TLS 1.0"},
		{"tls alert", []byte("\x15\x03\x01\x00\x02\x02\x46"), "ssl", "TLS alert"},
		{"xmpp", []byte("<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' id='abc' from='chat.example.com' version='1.0'>"), "xmpp-client", "XMPP stream from chat.example.com"},
		{"irc", []byte(":irc.example.net NOTICE * :*** Looking up your hostname...\r\n"), "irc", ":irc.example.net NOTICE * :*** Looking up your hostname..."},
		{"sip", []byte("SIP/2.0 200 OK\r\nVia: SIP/2.0/TCP nm;branch=foo\r\nServer: Asterisk PBX 20.5.0\r\nContent-Length: 0\r\n\r\n"), "sip", "Asterisk PBX 20.5.0"},
		{"rtsp", []byte("RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: GStreamer RTSP server\r\n\r\n"), "rtsp", "GStreamer RTSP server"},
	} {
		got := parseBanner(tc.in)
		if got.Name != tc.svc || got.String() != tc.want {
			t.Errorf("%s: got name %q %q (%+v), want %q %q", tc.name, got.Name, got.String(), got, tc.svc, tc.want)
		}
	}
}

func TestParseBannerIgnoresNoise(t *testing.T) {
	for _, in := range [][]byte{
		{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		{0x20, 0x02, 0x05},             // short
		{0x03, 0x00, 0x00, 0x13, 0x01}, // TPKT without X.224 CC
		[]byte("E\xff\xff\xff\xffSFATAL\x00"),
		{0x30, 0x03, 0x02, 0x01, 0x01}, // LDAP envelope without an operation
	} {
		if got := parseBanner(in); got.score() > 1 || got.Name != "" {
			t.Errorf("%q parsed as %+v", in, got)
		}
	}
}

func snmpV1Response(community, value string) []byte {
	sysName := []byte{0x2b, 6, 1, 2, 1, 1, 5, 0}
	varbind := tlv(0x30, tlv(0x30, tlv(0x06, sysName), tlv(0x04, []byte(value))))
	pdu := tlv(0xa2, tlv(0x02, []byte{0x4c, 0x33, 0xa7, 0x56}), tlv(0x02, []byte{0}), tlv(0x02, []byte{0}), varbind)
	return tlv(0x30, tlv(0x02, []byte{0}), tlv(0x04, []byte(community)), pdu)
}

func TestParseUDPBanner(t *testing.T) {
	ntp := make([]byte, 48)
	ntp[0], ntp[1] = 0x24, 2 // v4 server, stratum 2
	ntpUnsync := make([]byte, 48)
	ntpUnsync[0], ntpUnsync[1] = 0x1c, 16 // v3 server, stratum 16
	ntpControl := cat([]byte{0x16, 0x82, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x50}, []byte(`version="ntpd 4.2.8p15@1.3728-o Wed Sep 23 11:46:38 UTC 2020 (1)", processor="x86_64"`))
	engineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x80, 0x5c, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70}
	usm := tlv(0x30, tlv(0x04, engineID), tlv(0x02, []byte{3}), tlv(0x02, []byte{0x12, 0x34}), tlv(0x04), tlv(0x04), tlv(0x04))
	snmpV3 := tlv(0x30, tlv(0x02, []byte{3}),
		tlv(0x30, tlv(0x02, []byte{0x4a, 0x69}), tlv(0x02, []byte{0x00, 0xff, 0xe3}), tlv(0x04, []byte{0}), tlv(0x02, []byte{3})),
		tlv(0x04, usm),
		tlv(0x30, tlv(0x04, engineID), tlv(0x04), tlv(0xa8, tlv(0x02, []byte{1}), tlv(0x02, []byte{0}), tlv(0x02, []byte{0}), tlv(0x30))))
	for _, tc := range []struct {
		name string
		port uint16
		in   []byte
		svc  string
		want string
	}{
		{"ntp server", 123, ntp, "ntp", "NTP v4 (secondary server)"},
		{"ntp unsynchronized", 123, ntpUnsync, "ntp", "NTP v3 (unsynchronized)"},
		{"ntpd control", 123, ntpControl, "ntp", "ntpd 4.2.8p15"},
		{"ntp shape off port", 9999, ntp, "", ""},
		{"dnsmasq", 53, dnsVersionReply("dnsmasq-2.90"), "domain", "dnsmasq 2.90"},
		{"unbound", 53, dnsVersionReply("unbound 1.19.2"), "domain", "Unbound 1.19.2"},
		{"snmp v1 public", 161, snmpV1Response("public", "router1.example.net"), "snmp", "SNMPv1 server (community public) router1.example.net"},
		{"snmp v3 net-snmp", 161, snmpV3, "snmp", "net-snmp SNMPv3 server"},
		{"ssdp", 1900, []byte("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: upnp:rootdevice\r\nSERVER: Linux/5.15 UPnP/1.1 MiniUPnPd/2.3.3\r\n\r\n"), "", "MiniUPnPd 2.3.3 (Linux/5.15 UPnP/1.1)"},
		{"sip", 5060, []byte("SIP/2.0 200 OK\r\nUser-Agent: FreeSWITCH-mod_sofia/1.10.11\r\n\r\n"), "sip", "FreeSWITCH-mod_sofia 1.10.11"},
		{"binary noise", 4500, []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}, "", ""},
	} {
		got := parseUDPBanner(tc.port, tc.in)
		if got.Name != tc.svc || got.String() != tc.want {
			t.Errorf("%s: got name %q %q (%+v), want %q %q", tc.name, got.Name, got.String(), got, tc.svc, tc.want)
		}
	}
}

func TestServiceScoreKeepsTheMostRevealingAnswer(t *testing.T) {
	tg := &target{services: map[portKey]Service{}}
	k := portKey{packet.ProtoTCP, 6379}
	tg.service(k, parseBanner([]byte("-NOAUTH Authentication required.\r\n")))
	tg.service(k, parseBanner([]byte("$3500\r\n# Server\r\nredis_version:7.2.4\r\n")))
	tg.service(k, parseBanner([]byte("-ERR unknown command\r\n")))
	if got := tg.services[k].String(); got != "Redis key-value store 7.2.4" {
		t.Errorf("got %q", got)
	}
}

// udpVersionSession runs nmap -sU style probes (with nmap's protocol
// payloads on 123 and 161) that NTP and SNMP answer; withTCPVersion adds a
// TCP SYN scan and a -sV banner grab from the same source.
func udpVersionSession(t *testing.T, withTCPVersion bool) *Report {
	s := newSim(t, true)
	if withTCPVersion {
		for i, port := range []uint16{21, 22, 23, 25, 80, 110, 139, 443, 445, 3389, 8080, 8443} {
			s.step(time.Millisecond)
			s.tcp(attacker, 40000, host, port, packet.SYN, 1024, uint8(40+i), nmapSynOpts, "")
			if port == 22 {
				s.tcp(host, port, attacker, 40000, packet.SYN|packet.ACK, 64240, 64, linuxSynOpts, "")
				s.tcp(attacker, 40000, host, port, packet.RST, 0, 54, nil, "")
			} else {
				s.tcp(host, port, attacker, 40000, packet.RST|packet.ACK, 0, 64, nil, "")
			}
		}
		s.step(time.Second)
		s.tcp(attacker, 50001, host, 22, packet.SYN, 64240, 54, linuxSynOpts, "")
		s.tcp(host, 22, attacker, 50001, packet.SYN|packet.ACK, 65160, 64, linuxSynOpts, "")
		s.tcp(attacker, 50001, host, 22, packet.ACK, 502, 54, nil, "")
		s.tcp(host, 22, attacker, 50001, packet.PSH|packet.ACK, 510, 64, nil, "SSH-2.0-OpenSSH_9.6p1\r\n")
		s.tcp(attacker, 50001, host, 22, packet.FIN|packet.ACK, 502, 54, nil, "")
	}

	ntpReq := make([]byte, 48)
	ntpReq[0] = 0xe3
	ntpReply := make([]byte, 48)
	ntpReply[0], ntpReply[1] = 0x24, 3
	snmpGet := snmpV1Response("public", "")
	for _, port := range []uint16{53, 67, 68, 69, 123, 135, 137, 138, 161, 500, 514, 1900} {
		s.step(time.Millisecond)
		switch port {
		case 123:
			s.udp(attacker, 60000, host, port, 44, string(ntpReq))
			s.udp(host, port, attacker, 60000, 64, string(ntpReply))
		case 161:
			s.udp(attacker, 60000, host, port, 44, string(snmpGet))
			s.udp(host, port, attacker, 60000, 64, string(snmpV1Response("public", "nm-target")))
		default:
			s.udp(attacker, 60000, host, port, 44, "")
		}
	}
	s.step(5 * time.Second)
	return s.final()
}

func TestUDPVersionsShownInVersionScans(t *testing.T) {
	r := udpVersionSession(t, true)
	if !r.VersionScan {
		t.Fatal("version scan not detected")
	}
	for _, want := range []struct {
		port    uint16
		service string
		version string
	}{{123, "ntp", "NTP v4 (secondary server)"}, {161, "snmp", "SNMPv1 server (community public) nm-target"}} {
		p := portOf(r, want.port, "udp")
		if p == nil || p.State != "open" || p.Service != want.service || p.Version != want.version {
			t.Errorf("%d/udp = %+v", want.port, p)
		}
	}
	if !strings.Contains(r.Output, "SNMPv1 server (community public) nm-target") {
		t.Errorf("rendered report lacks the SNMP version:\n%s", r.Output)
	}
}

func TestPlainUDPScanHasNoVersionColumn(t *testing.T) {
	// nmap -sU sends the same NTP and SNMP payloads without -sV; the
	// reconstruction must not claim version detection it did not do.
	r := udpVersionSession(t, false)
	if r.VersionScan || r.Banners {
		t.Fatalf("version scan reported for a plain UDP scan: %+v", r.Techniques)
	}
	if p := portOf(r, 161, "udp"); p == nil || p.State != "open" || p.Version != "" {
		t.Errorf("161/udp = %+v", p)
	}
	if strings.Contains(r.Output, "VERSION") {
		t.Errorf("plain -sU output has a VERSION column:\n%s", r.Output)
	}
}

// The parsers run on bytes an attacker can choose; they must never panic.
func FuzzParseBanner(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("SSH-2.0-x\r\n"), []byte("HTTP/1.1 200 OK\r\nServer: a/1\r\n\r\n"), []byte("220 (vsFTPd 3.0.5)\r\n"),
		[]byte("\xff\xfa\x18"), []byte("\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x1f\x08\x00\x02\x00\x00\x00"),
		pgError("SFATAL", "C0A000", "Mx"), mongoReply(map[string]string{"version": "7"}), amqpStart("product", "R"),
		dnsVersionReply("9.18"), serverHello(0x0303, cat(be16b(0x002b), be16b(2), be16b(0x0304))),
		snmpV1Response("public", "x"), {0x16, 0x03, 0x03, 0, 0, 0x02},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = parseBanner(b)
		_ = parseUDPBanner(123, b)
		_ = parseUDPBanner(161, b)
	})
}
