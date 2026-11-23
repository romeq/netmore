package scan

import "github.com/romeq/netmore/internal/packet"

var tcpServices = map[uint16]string{
	7: "echo", 9: "discard", 13: "daytime", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
	37: "time", 43: "whois", 53: "domain", 79: "finger", 80: "http", 88: "kerberos-sec",
	106: "pop3pw", 110: "pop3", 111: "rpcbind", 113: "ident", 119: "nntp", 135: "msrpc",
	139: "netbios-ssn", 143: "imap", 179: "bgp", 389: "ldap", 427: "svrloc", 443: "https",
	445: "microsoft-ds", 465: "smtps", 513: "login", 514: "shell", 515: "printer", 548: "afp",
	554: "rtsp", 587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync", 990: "ftps",
	993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "ms-sql-s", 1521: "oracle",
	1723: "pptp", 1883: "mqtt", 2049: "nfs", 2375: "docker", 2376: "docker-tls", 2379: "etcd-client",
	3000: "ppp", 3128: "squid-http", 3268: "globalcatLDAP", 3306: "mysql", 3389: "ms-wbt-server",
	3690: "svn", 4369: "epmd", 5000: "upnp", 5060: "sip", 5222: "xmpp-client", 5432: "postgresql",
	5601: "kibana", 5672: "amqp", 5900: "vnc", 5984: "couchdb", 6000: "X11", 6379: "redis",
	6443: "kubernetes-api", 6667: "irc", 7001: "afs3-callback", 8000: "http-alt", 8008: "http",
	8080: "http-proxy", 8081: "http-alt", 8086: "influxdb", 8443: "https-alt", 8888: "http-alt",
	9000: "cslistener", 9042: "cassandra", 9090: "zeus-admin", 9092: "kafka", 9100: "jetdirect",
	9200: "elasticsearch", 9418: "git", 10000: "snet-sensor-mgmt", 10250: "kubelet",
	11211: "memcache", 15672: "rabbitmq-mgmt", 25565: "minecraft", 27017: "mongod", 50000: "ibm-db2",
}

var udpServices = map[uint16]string{
	7: "echo", 53: "domain", 67: "dhcps", 68: "dhcpc", 69: "tftp", 111: "rpcbind", 123: "ntp",
	135: "msrpc", 137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 161: "snmp",
	162: "snmptrap", 443: "https", 445: "microsoft-ds", 500: "isakmp", 514: "syslog", 520: "route",
	623: "asf-rmcp", 631: "ipp", 998: "puparp", 1194: "openvpn", 1434: "ms-sql-m", 1701: "L2TP",
	1812: "radius", 1900: "upnp", 3478: "stun", 4500: "nat-t-ike", 5060: "sip", 5353: "zeroconf",
	11211: "memcache", 51820: "wireguard",
}

var ipProtocols = map[uint16]string{
	0: "hopopt", 1: "icmp", 2: "igmp", 4: "ipv4", 6: "tcp", 17: "udp", 41: "ipv6", 47: "gre",
	50: "esp", 51: "ah", 58: "ipv6-icmp", 89: "ospfigp", 103: "pim", 112: "vrrp", 132: "sctp",
}

func serviceName(proto uint8, port uint16) string {
	var m map[uint16]string
	switch proto {
	case packet.ProtoTCP:
		m = tcpServices
	case packet.ProtoUDP:
		m = udpServices
	default:
		m = ipProtocols
	}
	if s, ok := m[port]; ok {
		return s
	}
	return "unknown"
}
