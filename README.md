# NetMore

[![CI](https://github.com/romeq/netmore/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/romeq/netmore/actions/workflows/ci.yml)

NetMore watches a host's network traffic and SSH logs, recognises attack-surface
reconnaissance (nmap and similar scanners), and answers three questions for every
scanner it sees:

1. **What was sent** – which techniques and probes (`-sS`, `-sU`, `-O`, `-sV`, NSE, …),
   and the nmap command that would reproduce them.
2. **What it resulted in** – an nmap-style report rebuilt from *this host's own replies*,
   i.e. exactly what the scanner learned, including service versions that leaked.
3. **Where it came from** – address, reverse DNS, optional GeoIP/ASN, hop distance and
   OS family of the scanner's stack, MAC address when it is on the local segment.

It also monitors SSH access, follows every scanner afterwards to tell an attacker who
comes back from a bot that only catalogues ports, sends notifications and blocks hostile
sources through fail2ban, CrowdSec or any firewall command – on top of whatever else the
server runs, without touching its configuration.

```
[HIGH] web1: 192.168.155.3 scanned 1000 ports, 2 open
→ Banned for 24h via CrowdSec

Scanner saw and could have fingerprinted
• OS: Linux 6.12.48
• 22/tcp  OpenSSH 9.7 (protocol 2.0)
• 80/tcp  nginx
• 998 others closed

Scan (nmap, HTTP probes)
• Requested GET /, POST /sdk, GET /HNAP1 (+2 more)
• nmap -sS -sV -O 192.168.155.2
   • 1000 ports in 18s, from 07:00:52
   • OS detection: 14 of 16 probes answered
```

## Features

- **Scan reconstruction** – TCP SYN, connect, FIN/NULL/Xmas/Maimon, ACK/Window, UDP,
  IP protocol, host discovery, OS and version detection, NSE, fragmentation, timing,
  decoys; ZMap and masscan-like tools; IPv4 and IPv6.
- **Leaked service versions** – read from the host's own answers: SSH, HTTP, mail, SMB,
  databases, message brokers, DNS, TLS, SNMP, NTP and more.
- **SSH monitoring** – every login, brute force and pre-auth probe from `auth.log`,
  `secure` or journald, correlated with earlier scans.
- **Follow-up** – a timeline and verdict for every scanner: did it come back and try to
  log in, or scan and leave?
- **Notifications** – ntfy (default), webhook, Slack, Discord, Telegram, Gotify, email,
  Pushover, Pushbullet, Signal, Matrix, Teams, Mattermost, Rocket.Chat, Google Chat,
  Zulip, PagerDuty, Opsgenie, Apprise, or any command.
- **Banning** – through fail2ban, CrowdSec or any firewall command; only sources that
  completed a TCP handshake, never your gateways, resolvers or allowlist.
- **Plays well with others** – `netmore doctor` checks fail2ban, firewalls, Docker,
  Kubernetes, CrowdSec, sshd, logrotate and log shippers, and says what to fix.
- **Hardened** – a sandboxed systemd service or an unprivileged user, bounded state,
  fuzzed parsers, upgrades that roll back.
- **Offline analysis** – `netmore analyze` reconstructs scans from a pcap file.
- **Web view** – an optional read-only frontend for the events.

## Quick start

Requirements: Linux (macOS works for development and offline analysis), Go ≥ 1.27, a C
compiler and libpcap headers (`apt install build-essential libpcap-dev`).

```bash
sudo git clone https://github.com/romeq/netmore /srv/netmore && cd /srv/netmore
```

```bash
sudo make install
```

```bash
sudoedit /etc/netmore/netmore.yaml
```

```bash
sudo netmore check-config && sudo netmore test-notify
```

```bash
sudo systemctl enable --now netmore
```

Or with Docker, in the source tree:

```bash
echo "NETMORE_NTFY_TOPIC=netmore-$(openssl rand -hex 8)" > netmore.env && docker compose up -d
```

Then see what it found:

```bash
sudo netmore stats
```

```bash
sudo netmore show 192.168.155.3
```

## Documentation

The [wiki](https://github.com/romeq/netmore/wiki) has the full documentation:

| Topic | Pages |
|---|---|
| Installation | [Overview](https://github.com/romeq/netmore/wiki/Installation), [on a host](https://github.com/romeq/netmore/wiki/Install-on-a-host), [without root](https://github.com/romeq/netmore/wiki/Running-unprivileged), [Docker](https://github.com/romeq/netmore/wiki/Docker), [Podman](https://github.com/romeq/netmore/wiki/Podman), [Kubernetes](https://github.com/romeq/netmore/wiki/Kubernetes), [web frontend](https://github.com/romeq/netmore/wiki/Web-frontend), [systemd services](https://github.com/romeq/netmore/wiki/Systemd-services), [maintenance and upgrades](https://github.com/romeq/netmore/wiki/Maintenance) |
| Configuration | [Configuration file](https://github.com/romeq/netmore/wiki/Configuration), [notifications](https://github.com/romeq/netmore/wiki/Notifications), [banning](https://github.com/romeq/netmore/wiki/Banning) |
| Co-running | [Running alongside other software](https://github.com/romeq/netmore/wiki/Running-alongside-other-software) |
| Capabilities | [What NetMore recognises](https://github.com/romeq/netmore/wiki/Capabilities), [what scanners do next](https://github.com/romeq/netmore/wiki/What-scanners-do-next), [commands](https://github.com/romeq/netmore/wiki/Commands) |
| Restrictions | [Limitations and limits](https://github.com/romeq/netmore/wiki/Restrictions) |
| Security | [Trust model and hardening](https://github.com/romeq/netmore/wiki/Security) |
| Uninstallation | [Removing NetMore](https://github.com/romeq/netmore/wiki/Uninstallation) |

Every configuration key is also documented in [`netmore.example.yaml`](netmore.example.yaml).

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md). The wiki's
[Security](https://github.com/romeq/netmore/wiki/Security) page describes what NetMore
trusts, how it is hardened and what is left to you.

## Development

```bash
make test
```

runs the Go tests and the shell tests of the install and upgrade scripts. The
[Development](https://github.com/romeq/netmore/wiki/Development) page describes the source
layout, fuzzing and CI.
