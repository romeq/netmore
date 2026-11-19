# NetMore

NetMore watches a host's network traffic and SSH logs, recognises attack-surface
reconnaissance (nmap and similar scanners), and answers three questions for every
scanner it sees:

1. **What was sent** – which techniques and probes (`-sS`, `-sU`, `-O`, `-sV`, NSE, …),
   and the nmap command that would reproduce them.
2. **What it resulted in** – an nmap-style report rebuilt from *this host's own replies*,
   i.e. exactly what the scanner learned, including service versions that leaked.
3. **Where it came from** – address, reverse DNS, optional GeoIP/ASN, hop distance and
   OS family of the scanner's stack, MAC address when it is on the local segment.

It also monitors SSH access (every successful login, brute force, pre-auth probes),
correlates the two ("login from an address that scanned you an hour ago"), sends
notifications (ntfy.sh by default) and blocks hostile sources through fail2ban.

```
[HIGH] Scan from 192.168.155.3: TCP SYN scan (-sS), service/version detection (-sV), OS detection (-O) (2 open of 2000 probed)
Source: 192.168.155.3 (nm-attacker.nmnet) | private network | Linux/BSD/macOS-like stack (initial TTL 64)
Tool: nmap
Equivalent command: nmap -sS -sV -O -p 1-2000 192.168.155.2
Scanner saw open: 22/tcp ssh (OpenSSH 9.7 (protocol 2.0)), 80/tcp http
Actions: banned via fail2ban jail netmore

# NetMore reconstruction of a scan from 192.168.155.3
Nmap scan report for 192.168.155.2
Host is up (0.0000040s latency).
Not shown: 1998 closed tcp ports (reset)
PORT   STATE SERVICE REASON  VERSION
22/tcp open  ssh     syn-ack OpenSSH 9.7 (protocol 2.0)
80/tcp open  http    syn-ack

OS detection: 9/16 fingerprint probes answered; partial fingerprint; the scanner can only guess the OS
Service detection: probes GetRequest, NULL
Nmap done: 1 IP address (1 host up) scanned in 32.74 seconds
```

## How it works

```
 libpcap (live) / pcap file ──► decoder ──► scan tracker ──┐
                                                           ├─► engine ──► fail2ban (ban)
 auth.log / secure / journald ──► sshd parser ──► SSH tracker ┘     ├──► origin lookup (rDNS, GeoIP)
                                                                  ├──► JSONL event store
                                                                  └──► notifiers (ntfy, …)
```

**Probe/response matching.** The tracker keeps one session per source address and a flow
table keyed by initiator → responder. Every probe is classified when it arrives, and the
host's answer (SYN-ACK, RST, UDP reply, ICMP unreachable with the quoted original
datagram) is matched back to it. Port states then follow nmap's own rules per technique
(e.g. FIN scan: RST → `closed`, silence → `open|filtered`; UDP: ICMP port-unreachable →
`closed`). States with more than 25 ports collapse into a `Not shown:` line, as nmap does.

**Why the reconstruction is the attacker's view.** On Linux, packet capture sees inbound
packets *before* netfilter and outbound packets *after* it. So probes are recorded even
when the firewall (or a fresh fail2ban ban) drops them, and only replies that actually
left the host count. If a ban lands mid-scan, the rest of the scan shows up as filtered or
without versions – exactly what nmap printed. Kernel ICMP rate limiting is reflected too.

**Sessions.** A source becomes a scanner once it probes `detection.min_ports` distinct
ports (10), or 3 ports when the probes carry a scanner fingerprint, or immediately for OS
detection, NSE traffic or nmap service probes. An early `scan_alert` goes out ~1 s after
detection (so bans happen while the scan is running); the full `scan_report` follows after
`session_idle` (90 s) of silence, or every `session_max` (1 h) for very long scans.
Activity below the threshold is remembered for `slow_scan_window` (6 h), so `-T0`/`-T1`
scans still add up.

## What is recognised

| Technique | Recognised by | Reconstructed states |
|---|---|---|
| TCP SYN `-sS` | raw SYN; nmap shape = window 1024–4096 + single MSS 1460 option; scanner kernel RSTs our SYN-ACK | open / closed / filtered |
| TCP connect `-sT` | OS-stack SYN (SACK/timestamps/wscale), full handshake, immediate close | open / closed (conn-refused) / filtered |
| FIN / NULL / Xmas / Maimon `-sF -sN -sX -sM` | flag combinations no real stack sends | closed / open\|filtered / filtered |
| ACK / Window `-sA -sW` | stray ACKs with nmap window and no options, or answered by RST | unfiltered / filtered |
| Custom flags `--scanflags` | any other flag combination | by SYN/FIN semantics |
| UDP `-sU` | datagrams to unopened flows, empty or protocol payloads | open / closed / open\|filtered / filtered |
| IP protocol `-sO` | non-TCP/UDP/ICMP protocols to the host | open / closed / open\|filtered |
| Host discovery `-sn -PE -PP -PM -PS443 -PA80` | ICMP echo (empty payload) / timestamp / netmask, SYN 443 + ACK 80 next to them | host up / down |
| OS detection `-O` | the 16-probe set: SEQ1–6 (TSval 0xFFFFFFFF, windows 1/63/4/4/16/512), ECN (win 3, urg 0xF7F5), T2–T7, IE1/IE2 (ICMP code 9), U1 (300 × `C`) | probes answered; whether a fingerprint was obtainable; this host's OS as exposed |
| Version detection `-sV` | nmap service probes (`GET / HTTP/1.0`, `HTTPOptions`, `GenericLines`, the `nice ports,/Trinity.txt.bak` 404 probe, `SIPOptions`, `mstshash=nmap`, RPC/X11/LPD probes), and repeat connections to found ports (NULL-probe banner grabs) | VERSION column from what this host sent back – see [Service versions](#service-versions) |
| NSE `-sC` / `--script` | `Nmap Scripting Engine` User-Agent, `nmaplowercheck`, `SSH-…-Nmap-…` client idents, default-script paths (`/robots.txt`, `OPTIONS`, `PROPFIND`, `/.git/HEAD`). Version-category scripts run by plain `-sV` (`/HNAP1`, `/evox/about`, `POST /sdk`) are not mistaken for `-sC` | HTTP requests and SSH client strings listed |
| Timing `-T0`…`-T2` | median gap between probes (5 min / 15 s / 0.4 s) | `-T3`/`-T4`/`-T5` reported as a probe rate |
| Port selection | contiguous ranges → `-p a-b`, 65 535 → `-p-`, ~1000 non-contiguous → default top ports, ~100 → `-F` | |
| Decoys `-D` / distributed scans | several sources sending the same probe order at the same moment | listed; note that spoofed sources may be innocent |
| Other tools | ZMap (IP ID 54321), option-less raw SYN (masscan-like), OS-socket scanners | `Tool:` line |
| Scanner origin | TTL of the scanner's *kernel* packets (nmap randomises raw-packet TTLs, so those are never used for distance), MAC on the local segment, rDNS, GeoIP/ASN | `Source:` line |

### Service versions

When a scan includes version detection, the VERSION column is filled from this host's
own answers – what the scanner received, parsed without contacting anything:

| Area | Services and what is read |
|---|---|
| Remote access | SSH ident; Telnet (negotiation stripped, first banner line); RDP (negotiated security: standard RDP, TLS, CredSSP/NLA, or "server requires NLA"); VNC protocol; X11 (open / access denied) |
| Web and VoIP | HTTP, RTSP and SIP `Server:` / `User-Agent:`, including UPnP `OS/x UPnP/1.0 product/y` strings |
| Mail and files | product and version from FTP, SMTP, POP3 and IMAP greetings: vsftpd, ProFTPD, Pure-FTPd, FileZilla, Microsoft FTP, Postfix, Exim, Sendmail, Exchange, OpenSMTPD, Dovecot, Courier, Cyrus, Zimbra; SMB1/SMB2 negotiate (dialect, "SMBv1 enabled") |
| Databases and caches | MySQL/MariaDB handshake; PostgreSQL startup error (protocol range); MongoDB reply (`version`); Redis/Valkey `INFO` (version, cluster mode) and auth errors; Memcached `version`/`stats` |
| Messaging | AMQP protocol header and `Connection.Start` (e.g. RabbitMQ and version); MQTT `CONNACK` (accepted / not authorized); XMPP stream (domain); IRC server notices |
| Infrastructure | DNS `version.bind` (BIND, dnsmasq, Unbound, Knot, PowerDNS, NSD) over TCP and UDP; LDAP responses (Active Directory recognised); TLS ServerHello version (1.0–1.3, via `supported_versions`) or alert |
| UDP | NTP (version, stratum; `ntpd` version from mode 6 replies); SNMP v1/v2c (community that worked, first returned value – nmap asks for `sysName`); SNMPv3 engine ID vendor (net-snmp, Cisco, Juniper, MikroTik, …); SSDP `SERVER:`; SIP |

If several answers reach one port, the most revealing one is kept (an `INFO` reply beats an
earlier `NOAUTH` error).

SSH monitoring parses sshd messages from `/var/log/auth.log`, `/var/log/secure`, journald
(`sshd`, `sshd-session`, `sshd-auth`), RFC 3164 and RFC 3339 syslog, busybox syslog and
bare `sshd -E` files, including rsyslog's `message repeated N times`. It reports:

- `ssh_login` – every accepted login (user, method, key fingerprint). Escalated to
  *critical* when it follows ≥ threshold failures from the same address ("possible
  successful brute force") or comes from an address that scanned the host in the last 24 h.
- `ssh_bruteforce` – failures from one source reach `bruteforce_threshold` within
  `bruteforce_window`; raised again each time the count doubles. Key-only servers are
  covered: invalid-user connections that close without a password attempt count too.
- `ssh_probe` – banner grabs and scanner handshakes (`Did not receive identification
  string`, bad/mismatched protocol versions, failed key exchange). Flagged when the client
  calls itself Nmap or the source was scanning.

## Install

Requirements: Linux (macOS works for development and offline analysis), Go ≥ 1.26, a C
compiler and libpcap headers (`apt install build-essential libpcap-dev`,
`dnf install gcc libpcap-devel`, `apk add gcc musl-dev libpcap-dev`). The binary needs
`libpcap` at runtime. Offline analysis of pcap files does not use libpcap.

```bash
make build
```

```bash
sudo make install
```

`make install` puts the binary in `/usr/local/bin`, the example config in
`/etc/netmore/netmore.yaml` (if none exists) and the systemd unit in place. Then set a
notification target and start it:

```bash
sudoedit /etc/netmore/netmore.yaml
```

```bash
sudo netmore check-config && sudo netmore test-notify
```

```bash
sudo systemctl enable --now netmore
```

`make dist` builds `linux-amd64` and `linux-arm64` binaries in a Go container.

### fail2ban

NetMore does not touch the firewall itself; fail2ban owns ban time, unbanning, recidive
and the firewall backend. Install the shipped jail and filter:

```bash
sudo make install-fail2ban && sudo systemctl reload fail2ban
```

Then set `fail2ban.enabled: true`. Modes:

- `client` (default) – runs `fail2ban-client set netmore banip <ip>`; immediate, needs root
  (the fail2ban socket is root-only).
- `log` – appends `… netmore[pid]: BAN <ip> kind=… reason="…"` to
  `/var/log/netmore/bans.log`, which the `netmore` jail watches. Works when NetMore runs
  unprivileged.
- `both` – both of the above.

The jail uses `maxretry = 1`, `bantime = 1d` and `banaction = %(banaction_allports)s`;
adjust `contrib/fail2ban/jail.d/netmore.local` to taste. fail2ban refuses to start a jail
whose log file is missing, so keep `/var/log/netmore/bans.log` present (the install
targets create it).

Bans are triggered by the event kinds in `fail2ban.on` (default `scan_alert`,
`scan_report`, `ssh_bruteforce`) at or above `fail2ban.min_severity` (default `medium`).
Successful logins never cause bans. Addresses in `allowlist`, the host's own addresses and
loopback are never banned.

### Privileges

Capture needs root or `CAP_NET_RAW` + `CAP_NET_ADMIN`; reading auth logs needs root or the
`adm` group; `fail2ban` `client` mode needs root. The systemd unit runs as root with a
read-only filesystem except NetMore's state/log directories and the fail2ban socket. To
run unprivileged, grant the capabilities to the binary, add the user to `adm`, and use
fail2ban `log` mode.

## Configuration

Everything is in one YAML file; [`netmore.example.yaml`](netmore.example.yaml) lists
every key with its default. `${VAR}` and `${VAR:-default}` are expanded from the
environment (the systemd unit reads `/etc/netmore/netmore.env`), so secrets need not be in
the file. Unknown keys are rejected.

The most important settings:

| Key | Default | Meaning |
|---|---|---|
| `interfaces` | first up non-loopback | capture interfaces (`any` on Linux for all) |
| `allowlist` | – | trusted sources: never reported as scanners, never banned |
| `capture.bpf` | `ip or ip6` | kernel filter; exclude trusted bulk traffic on busy hosts |
| `detection.min_ports` | 10 | distinct ports before plain connections count as a scan |
| `detection.session_idle` | 90s | silence that ends a scan and sends the full report |
| `ssh.source` | auto | `auto` (existing files, else journald), `file`, `journald` |
| `notify.min_severity` | medium | lower-severity events are stored, not sent |
| `notify.cooldown` | 10m | one notification per (kind, source) per cooldown; logins always sent |
| `fail2ban.enabled` | false | ban through fail2ban |
| `store.path` | `/var/lib/netmore/events.jsonl` | event log used by `stats` and `show` |

### Notifications

ntfy is the default notifier type and `https://ntfy.sh` the default server; a topic is
the only required value. With no `notify.targets` configured, setting the
`NETMORE_NTFY_TOPIC` environment variable (plus optional `NETMORE_NTFY_URL`,
`NETMORE_NTFY_TOKEN`) is enough. ntfy topics are public by name, so use a long random
topic or a token-protected server.

```yaml
notify:
  targets:
    - type: ntfy
      topic: netmore-7f3c9a1e2b
      token: ${NTFY_TOKEN}            # or username/password; url for self-hosted
    - type: telegram
      token: ${TELEGRAM_BOT_TOKEN}
      chat_id: "123456789"
      kinds: [ssh_login, scan_report] # only these event kinds
      min_severity: high              # per-target threshold
```

| `type` | Required | Notes |
|---|---|---|
| `ntfy` | `topic` | priority 2–5 from severity, emoji tags, nmap output as a Markdown code block (`markdown: false` to disable), `click` URL |
| `webhook` | `url` | POSTs JSON `{title, message, details, severity, kind, event}` with the full event; optional `headers` |
| `slack` | `url` | incoming webhook |
| `discord` | `url` | webhook (2000-character limit respected) |
| `telegram` | `token`, `chat_id` | HTML message with `<pre>` block |
| `gotify` | `url`, `token` | Markdown display extra |
| `email` | `smtp_host`, `from`, `to` | port 587 STARTTLS by default, 465 implicit TLS, `username`/`password` |
| `pushover` | `token` (application), `user_key` | priority 1 for critical, −1 below medium; monospace when a reconstruction is attached; optional `device` |
| `pushbullet` | `token` (access token) | note push; optional `device` (device iden) or `channel` (channel tag) |
| `signal` | `url`, `from`, `to` | through a [signal-cli-rest-api](https://github.com/bbernhard/signal-cli-rest-api) server; `to` takes numbers and `group.…` IDs |
| `matrix` | `url` (homeserver), `token` (access token), `room` | room ID (`!id:server`) or alias (`#name:server`, resolved once); HTML message with `<pre>` block |
| `teams` | `url` | Microsoft Teams Workflows webhook; Adaptive Card coloured by severity, reconstruction in monospace |
| `mattermost` | `url` | incoming webhook; optional `channel` override |
| `rocketchat` | `url` | incoming webhook; optional `channel` override |
| `googlechat` | `url` | space webhook (the full URL including `key` and `token`) |
| `zulip` | `url`, `username` (bot email), `token` (API key), `channel` or `to` | channel message under `topic` (default `netmore`), or a direct message to the `to` addresses |
| `pagerduty` | `routing_key` | Events API v2; severity critical/error/warning/info; one `dedup_key` per (host, scan, source), so a scan's alert and report land in one incident |
| `opsgenie` | `token` (API key) | priority P1–P5 from severity, same grouping via `alias`; `url: https://api.eu.opsgenie.com` for the EU region |
| `apprise` | `url`, and `key` or `urls` | an [Apprise API](https://github.com/caronc/apprise-api) server, which reaches 100+ further services; `key` uses its stored configuration, `urls` is stateless; optional `tag`, `markdown: true` |
| `command` | `command` | runs a program (no shell) with the `webhook` JSON on stdin and `NETMORE_TITLE`, `NETMORE_MESSAGE`, `NETMORE_DETAILS`, `NETMORE_SEVERITY`, `NETMORE_KIND`, `NETMORE_SOURCE`, `NETMORE_HOST`, `NETMORE_EVENT_ID` in the environment; a non-zero exit is a failed delivery |

Aliases: `smtp` = `email`, `msteams` = `teams`, `rocket.chat` = `rocketchat`, `google_chat` /
`gchat` = `googlechat`, `exec` = `command`. `url` also overrides the API endpoint of the
hosted services (Pushover, Pushbullet, Telegram, PagerDuty, Opsgenie), e.g. for a proxy.

Every message carries the title, the summary (source/origin, tool, equivalent command,
exposed ports, actions taken) and, for scans, the nmap-style reconstruction, truncated to
each platform's limit. Delivery is asynchronous with three attempts.

### Events and severities

| Kind | Severity | Sent by default |
|---|---|---|
| `scan_alert` – scan detected, partial view | medium; high with `-O`/`-sV`/NSE | yes (`notify.scan_progress`) |
| `scan_report` – full reconstruction when the scan ends | same | yes |
| `ssh_login` | medium; high for root; critical after a brute force or a scan from the same address | yes (`ssh.notify_logins`) |
| `ssh_bruteforce` | high | yes |
| `ssh_probe` | low; medium if Nmap or part of a scan | only if `min_severity` allows |
| `ssh_logout` | info | stored only |
| `ban` | that of the triggering event | stored only (the trigger's notification says "banned") |

## Commands

```bash
netmore run -c /etc/netmore/netmore.yaml
```

```bash
netmore analyze -r capture.pcap --local 203.0.113.10 --summary
```

`analyze` reconstructs every scan in a pcap/pcapng file (`tcpdump -s 1024 -w capture.pcap`
is enough). Without `--local`, any address that received probes is treated as a target.
`--json` prints full reports; `--auth-log /var/log/auth.log` summarises logins, brute-force
sources and probes from an SSH log.

```bash
netmore stats -since 168h
```

```bash
netmore show 198.51.100.23
```

`stats` aggregates the event store (event kinds, top sources, techniques, tools, open ports
seen by scanners, SSH users tried, countries, logins, bans). `show` prints the stored
reconstruction for a source address or event ID (`-all` for every match).
`test-notify` sends a sample alert to every target; `check-config` validates the file.

The event store is append-only JSON lines; rotate it with logrotate's `copytruncate`.

## Verification

Besides unit tests (`make test`), the detector was checked against real nmap 7.95 traffic
between Linux containers, capturing on the target. For `-sS -sV -O`, `-sU --top-ports 25`,
`-sF`, `-sX`, `-sA`, `-sT -sC` and `-sS -p-` the reconstructed port tables match nmap's
own output state-for-state (25/25 UDP states, 65 533 closed + 2 open for `-p-`), the
OS-probe answer count matches nmap's fingerprint (`T2/T3` unanswered), and the inferred
commands are the ones that were run. Those captures and nmap's output are kept in
`internal/scan/testdata` and replayed by `TestRealNmapScans`. A live run with fail2ban banned an SSH brute-forcer
after the 5th failure and an nmap scanner mid-scan; nmap's `-sV` phase then got nothing,
and NetMore's report showed the same, delivered to a local ntfy server.

## Limitations

- Payload-based detection (service probes, NSE, banners) needs plaintext; TLS and SSH
  encryption hide later traffic. Scan *technique* detection does not depend on payloads.
- `-sW` is indistinguishable from `-sA` on the wire and is reported as ACK/Window.
- Idle scans (`-sI`) appear to come from the zombie host; decoys (`-D`) are grouped, but
  the spoofed addresses can be innocent – consider adding them to the allowlist or using
  `fail2ban.on` without `scan_alert` on networks where this matters.
- Fragmented probes (`-f`), SCTP scans (`-sY`/`-sZ`) and nmap's IPv6 OS-detection probe
  set are not specifically recognised (IPv6 port scans are).
- `-T3`, `-T4` and `-T5` overlap; they are reported as a probe rate.
- Plain `-sU` already sends nmap's protocol payloads (NTP, SNMP, DNS `version.bind`), so
  UDP traffic alone cannot reveal `-sV`. UDP versions are shown when the same scan also ran
  TCP version detection; a UDP-only `-sU -sV` is reported without the VERSION column.
- Latency is the scanner's kernel turnaround measured at this host, usually lower than the
  RTT nmap prints.
- A ban is only as fast as fail2ban: very fast scans (`-T4` SYN sweeps) usually finish
  their port phase before it lands; follow-up version, OS and script probing is cut off.

## Development

```
cmd/netmore         CLI: run, analyze, stats, show, test-notify, check-config
internal/packet     decoded packet model
internal/capture    libpcap live capture, pure-Go pcap/pcapng reader, decoder
internal/scan       probe classification, nmap signatures, sessions, report and rendering
internal/sshmon     sshd log parsing, brute-force tracking, file/journald followers
internal/engine     correlation, severity, bans, enrichment, storage, notification
internal/notify     dispatcher and notifiers (ntfy, chat, push, incident tools, Apprise, command)
internal/jail       fail2ban integration
internal/origin     reverse DNS and MaxMind GeoIP/ASN lookup
internal/event      event model and JSONL store
internal/config     YAML config with defaults and validation
contrib/            fail2ban filter and jail, systemd unit
```

```bash
make test
```

The scan tests in `internal/scan/scan_test.go` drive the tracker with synthetic packet
sequences shaped like nmap's; they are the quickest way to try a new detection.
