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

It also monitors SSH access (every successful login, brute force, pre-auth probes),
correlates the two ("login from an address that scanned you an hour ago"), keeps watching
every scanner afterwards to tell an attacker who comes back to try something from a bot
that only catalogues ports (see [What scanners do next](#what-scanners-do-next)), sends
notifications (ntfy.sh by default) and blocks hostile sources through fail2ban, CrowdSec
or any firewall command. It is built to run on top of whatever else the server runs –
UFW, firewalld, CrowdSec, Docker, Kubernetes, log shippers – without touching their
configuration, and `netmore doctor` says when their configuration stops NetMore from
working (see [Running alongside other software](#running-alongside-other-software)).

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

From 192.168.155.3
• Private network
• Linux/BSD/macOS-like TTL

Previously
• 2 scans (nmap, unidentified scanner)
• 2 SSH probes, 10 HTTP connections, 1 failed SSH login
```

`netmore show 192.168.155.3` prints what the scanner saw as nmap would have:

```
# NetMore reconstruction of a scan from 192.168.155.3
Nmap scan report for 192.168.155.2
Host is up (0.0000040s latency).
Not shown: 998 closed tcp ports (reset)
PORT   STATE SERVICE REASON  VERSION
22/tcp open  ssh     syn-ack OpenSSH 9.7 (protocol 2.0)
80/tcp open  http    syn-ack nginx

OS detection: 14/16 fingerprint probes answered; the scanner likely identified this host's OS (Linux 6.12.48)
Service detection: probes GetRequest, NULL
Nmap done: 1 IP address (1 host up) scanned in 17.79 seconds
```

## How it works

```
 libpcap (live) / pcap file ──► decoder ──► scan tracker ──┐
                                                           ├─► engine ──► fail2ban (ban)
 auth.log / secure / journald ──► sshd parser ──► SSH tracker ┘     ├──► origin lookup (rDNS, GeoIP)
                                                                  ├──► JSONL event store
                                                                  └──► notifiers (ntfy, …)
```

**Probe/response matching.** The tracker keeps one session per source (an address, or an
IPv6 network, see below) and a flow table keyed by initiator → responder. Every probe is
classified when it arrives, and the host's answer (SYN-ACK, RST, UDP reply, ICMP
unreachable with the quoted original datagram) is matched back to it. Probes split into IP
fragments (`-f`, `--mtu`) are reassembled as the host's stack does: only complete
datagrams count, and a fragment that overlaps part of another discards the datagram. Port
states then follow nmap's own rules per technique (e.g. FIN scan: RST → `closed`,
silence → `open|filtered`; UDP: ICMP port-unreachable → `closed`). States with more than
25 ports collapse into a `Not shown:` line, as nmap does.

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

**IPv6 sources.** An IPv6 host can use any address of its /64, so the addresses of one
/64 (`ipv6_prefix`) count as one source: their probes add up to one scan, their failed
SSH logins to one brute-force count, and a ban covers the network too (see
[Banning](#banning)). Reports name the network and the addresses that sent probes.
Addresses of networks this host is on, unique-local (`fc00::/7`) and link-local addresses
count on their own.

**Limits.** Sources can be spoofed, so what NetMore keeps is bounded: 100 000 sources,
500 000 flows and ICMP probes, and 1 048 576 targets and port records in all (262 144 per
source). When the records run out, sources that never became scanners are dropped first,
then the largest running scan is reported early; a report that hit its source's limit says
so in a note. When the sources are all scans, the least recently active are reported early
to make room, so a flood of them cannot keep the next scanner out. At most 1024 fragmented
datagrams per interface are reassembled at a time. For linking SSH activity to earlier
scans and bans, the last 24 hours of up to 100 000 sources are remembered.

## What is recognised

| Technique | Recognised by | Reconstructed states |
|---|---|---|
| TCP SYN `-sS` | raw SYN; nmap shape = window 1024–4096 + single MSS 1460 option; scanner kernel RSTs our SYN-ACK | open / closed / filtered |
| TCP connect `-sT` | OS-stack SYN (SACK/timestamps/wscale), full handshake, immediate close | open / closed (conn-refused) / filtered |
| FIN / NULL / Xmas / Maimon `-sF -sN -sX -sM` | flag combinations no real stack sends | closed / open\|filtered / filtered |
| ACK / Window `-sA -sW` | stray ACKs, with or without data, with nmap window and no options, or answered by RST | unfiltered / filtered |
| Custom flags `--scanflags` | any other flag combination, including SYN-ACKs a scanner built (nmap's shape or no options; a stack's SYN-ACK, such as backscatter, is ignored) | by SYN/FIN semantics |
| UDP `-sU` | datagrams to unopened flows, empty or protocol payloads | open / closed / open\|filtered / filtered |
| IP protocol `-sO` | non-TCP/UDP/ICMP protocols to the host | open / closed / open\|filtered |
| Host discovery `-sn -PE -PP -PM -PS443 -PA80` | ICMP echo (empty payload) / timestamp / netmask, SYN 443 + ACK 80 next to them | host up / down |
| OS detection `-O` | the 16-probe set: SEQ1–6 (TSval 0xFFFFFFFF, windows 1/63/4/4/16/512), ECN (win 3, urg 0xF7F5), T2–T7, IE1/IE2 (ICMP code 9), U1 (300 × `C`). Sent to more than 4 ports of a target, the same shapes are a port scan, reported from the first probe | probes answered; whether a fingerprint was obtainable; this host's OS as exposed |
| Version detection `-sV` | nmap service probes (`GET / HTTP/1.0`, `HTTPOptions`, `GenericLines`, the `nice ports,/Trinity.txt.bak` 404 probe, `SIPOptions`, `mstshash=nmap`, RPC/X11/LPD probes), and repeat connections to found ports (NULL-probe banner grabs) | VERSION column from what this host sent back – see [Service versions](#service-versions) |
| NSE `-sC` / `--script` | `Nmap Scripting Engine` User-Agent, `nmaplowercheck`, `SSH-…-Nmap-…` client idents, default-script paths (`/robots.txt`, `OPTIONS`, `PROPFIND`, `/.git/HEAD`). Version-category scripts run by plain `-sV` (`/HNAP1`, `/evox/about`, `POST /sdk`) are not mistaken for `-sC` | HTTP requests and SSH client strings listed |
| Fragmentation `-f` `--mtu` | probes in IP fragments, reassembled first | `-f` in the command, a note with the count |
| Timing `-T0`…`-T2` | median gap between probes (5 min / 15 s / 0.4 s) | `-T3`/`-T4`/`-T5` reported as a probe rate |
| Port selection | contiguous ranges → `-p a-b`, 65 535 → `-p-`, ~1000 non-contiguous → default top ports, ~100 → `-F` | |
| Decoys `-D` / distributed scans | several sources sending the same probe order at the same moment | up to 32 listed; note that spoofed sources may be innocent |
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
bare `sshd -E` files, including rsyslog's `message repeated N times`. From journald only
entries logged by root count (`_UID` 0, which journald takes from the kernel; the
identifier `sshd` is anyone's to use), except logouts, which the user's session process
logs. The client chooses its user name, and a name like `x from 203.0.113.50 port 22` is
still attributed to the address sshd logged after it. Control characters and
bidirectional overrides in user names and client messages are replaced with `?`. It
reports:

- `ssh_login` – every accepted login (user, method, key fingerprint). *Low*, so by default
  stored but not sent; *high* for root. Escalated to *critical* when it follows ≥ threshold
  failures from the same address ("possible successful brute force") or comes from an address
  that scanned the host in the last 24 h; at least *high* from one still watched for an
  earlier scan.
- `ssh_bruteforce` – failures from one source reach `bruteforce_threshold` within
  `bruteforce_window`; raised again each time the count doubles. Key-only servers are
  covered: invalid-user connections that close without a password attempt count too.
- `ssh_probe` – banner grabs and scanner handshakes (`Did not receive identification
  string`, bad/mismatched protocol versions, failed key exchange). Flagged when the client
  calls itself Nmap or the source was scanning. Stored only: verdicts and `show` list them.

## What scanners do next

A scan answers what someone learned about the host; what they do with it answers whether
they are after it. Every address that scans the host stays **watched** for
`followup.window` (7 days) after its latest activity, also across restarts, and everything
it does goes on its **timeline**:

- **SSH:** every failed login (users, methods), from the scan alert on, any successful
  login, and probes that never got to a login.
- **Connections to any port** after the scan ended, with what was sent first: the HTTP
  request line with `Host` and `User-Agent`, a TLS ClientHello with its server name, an
  SSH client ident (`SSH-2.0-libssh_0.9.6`), or the first bytes; connections that sent
  nothing; refused ones (closed ports).
- **UDP datagrams**, answered or not.
- **Attempts that got no reply**, listed as *blocked* after a NetMore ban: capture sees
  packets before the firewall drops them.
- **Further scans**, and NetMore's own bans.

Connections that turn out to be part of a new (slow) scan are reported as that scan. A
scan split by `detection.session_max` counts as one.

**Notifications.** The first time a scanner comes back and *tries* something (an SSH login
attempt, or data a service on this host answered), a `scan_return` event is stored, and
bans it if `ban.on` says so. It is not sent: brute force and logins are notified at once by
their own events, and everything else by the verdict.

Once the address has 2 or more timeline entries (the scan is one) and has been quiet for
`followup.quiet` (10m), a `scan_verdict` notification sends the whole timeline and a
verdict. After that, every `followup.update_interval` (24h) a verdict update sends whatever
is new, if anything; until then it is stored every `followup.interval` (10m), so `show` has
it. (Before `update_interval` existed, `interval` set how often updates were sent.) An address that never pauses gets its first verdict `followup.max_wait`
(1h) after its second entry at the latest.

```
[HIGH] web1: 203.0.113.50 came back and tried to log in
→ Banned via fail2ban at 10:18, 15 min after its scan

What it did
• 10:02  Scan (nmap): -sS -sV, 1000 ports; saw 22/tcp ssh, 80/tcp http
• 10:14  14 failures in 3m: root×9, admin×3, ubuntu×2 (password)
• 10:18  80/tcp  GET /wp-login.php HTTP/1.1 (Host: example.org; UA: Mozilla/5.0)
• 10:18  Banned via fail2ban
• 11:30  22/tcp  40 attempts, blocked
```

The verdict is the first that applies of: *came back and tried to log in*, *came back*
(anything this host answered), *came back, blocked* / *came back, no reply*, *scanned
again*, *scanned and left*. A verdict notification's severity is the highest of the entries
it reports, so updates made only of blocked attempts are low and stored, not sent, with
the default `notify.min_severity`.

**Known indexers.** Addresses of internet indexers (Shodan, Censys, Shadowserver,
Stretchoid) are labelled `known indexer (<name>)`, by AS number (needs the GeoIP ASN
database) or by reverse DNS under the service's own domain that **resolves back to the
address**: anyone can set their PTR record to `scanner.shodan.io`, only Shodan can make it
resolve back. Their returns and verdicts are low unless they try to log in.
`followup.indexers.reverse_dns` and `followup.indexers.asn` add more, e.g. domains seen in
your logs such as `censys-scanner.com` or `binaryedge.ninja`. With `origin.reverse_dns:
false`, only AS numbers are used.

**Watch first, ban later.** By default a scanner is banned when its scan ends (`ban.on`
includes `scan_report`), if it completed a TCP handshake (see [Banning](#banning)), so you
see that it came back, not what it would have tried. To see it, ban on the return
instead; the scanner then gets one attempt before the ban:

```yaml
ban:
  on: [scan_return, ssh_bruteforce]
```

Failed SSH logins from addresses that never scanned are stored too (`ssh_failures`, one
record per burst, not notified), so `show` and `stats` see them below the brute-force
threshold. `netmore show <ip>` prints any address's timeline and verdict.

## Install

Requirements: Linux (macOS works for development and offline analysis), Go ≥ 1.27, a C
compiler and libpcap headers (`apt install build-essential libpcap-dev`,
`dnf install gcc libpcap-devel`, `apk add gcc musl-dev libpcap-dev`). The binary needs
`libpcap` at runtime. Offline analysis of pcap files does not use libpcap.

Install from a clone that stays where it is; upgrades run from it (see
[Upgrading](#upgrading)):

```bash
sudo git clone https://github.com/romeq/netmore /srv/netmore && cd /srv/netmore
```

```bash
sudo make install
```

`make install` puts the binary and `netmore-upgrade` in `/usr/local/bin`, the example
config in `/etc/netmore/netmore.yaml` and an empty `/etc/netmore/netmore.env` (mode 0600,
for secrets) if they do not exist, the systemd unit, the upgrade
service and timer and a tmpfiles.d entry in `/usr/local/lib/systemd/system` and
`/usr/local/lib/tmpfiles.d` (vendor locations, so your own changes live in `/etc`), a
logrotate config in `/etc/logrotate.d`, and the example files for Kubernetes, Podman and
log shippers in `/usr/local/share/doc/netmore`. It ends by running `netmore doctor`. `PREFIX`, `BINDIR`, `SYSCONFDIR` and `DATADIR`
change the layout (paths in the installed files follow; prefixes other than `/usr` and
`/usr/local` put systemd files under `/etc`), and `DESTDIR` stages a package root. Then
set a notification target and start it:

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

**Your changes are never overwritten.** Every file the install targets put in place is
handled like a package manager's configuration file: a copy of what was installed is kept
in `/usr/local/share/netmore/dist`, and a later install replaces a file only if it is
still unchanged. A file you edited (or one that is a symlink, e.g. managed by Ansible or
Puppet) is kept, and the install says where the new version is:

```
netmore install: kept /etc/logrotate.d/netmore (changed locally); the new version is /usr/local/share/netmore/dist/etc/logrotate.d/netmore — compare with: diff -u /etc/logrotate.d/netmore /usr/local/share/netmore/dist/etc/logrotate.d/netmore
```

Installs made by earlier versions are recognised: a file installed before those copies
existed counts as unchanged if it matches a version of it in the checkout's git history
(a release tarball or shallow clone may lack that history; the file is then kept as if
changed). Their unit in `/etc/systemd/system` is removed if unchanged (and
`systemctl enable` is redone for the new location), otherwise kept with a note that it
now overrides the shipped unit.

`sudo make uninstall` stops and removes the service and the files it installed, but keeps
the configuration, the event store, the ban log, the `netmore` user and every file you
changed. The fail2ban integration stays until `sudo make uninstall-fail2ban`, which keeps
it too while `/etc/fail2ban/jail.d/netmore.local` exists (removing the filter would stop
fail2ban from loading your jail) and finishes with `fail2ban-client -t`.

### Upgrading

In the checkout:

```bash
sudo make upgrade
```

This brings the install to the newest commit of the branch the checkout follows (normally
`main`). It fetches, builds the new version, has it check `/etc/netmore/netmore.yaml`
(with the variables from `netmore.env`) and prints its `netmore doctor` findings, installs
it with its own `make install` – plus `install-fail2ban` and `install-unprivileged` where
those are installed, keeping your changed files as always – reloads fail2ban's `netmore`
jail if its files changed, and restarts the service if it was running. When the newest
commit is already installed, nothing happens. Local changes to tracked files, or local
commits the branch's upstream does not have, stop it before anything changes. A plain
`git pull && sudo make install` still works; `make upgrade` knows what is installed either
way.

**Going back.** `TO=` installs a specific commit or tag and pins the checkout there (it
is left on that commit, not on a branch); upgrades then leave it alone until you name a
branch again:

```bash
sudo make upgrade TO=4268d13
```

```bash
sudo netmore-upgrade main
```

`netmore-upgrade [BRANCH|COMMIT|TAG]` is the same command, installed by `make install`
with the checkout's location and the install layout filled in: use it when the checkout
is pinned to a commit older than `make upgrade` itself. Every commit from `5c94c59` on can
be installed (earlier versions' `make install` overwrote changed files). A version that
does not understand your current configuration is refused by its own `check-config`
before anything is installed.

**When an upgrade fails.** A version that fails to build, is rejected by
`check-config`, fails to install, or whose service does not start (or stops within 10
seconds) is rolled back: the checkout and the previous version are put back and the
service is restarted. The failure is recorded in `/var/lib/netmore-upgrade/upgrade.state`;
`netmore doctor` reports it as `upgrade.failed`, so the running service notifies you, and
`make upgrade` without `TO=` skips that commit until a newer one appears. Naming the
branch retries it: `sudo netmore-upgrade main`.

**Unattended upgrades.** `netmore-upgrade.timer` runs `netmore-upgrade` once a day, at a
random time in the four hours after midnight. It is off until you enable it:

```bash
sudo systemctl enable --now netmore-upgrade.timer
```

```bash
journalctl -u netmore-upgrade
```

The upgrade service also finds Go in `/usr/local/go/bin`, where the official tarball puts
it. Git commands run as the checkout's owner, so root never leaves files in your `.git`
and fetches use that user's SSH keys; a checkout owned by root works the same way. Root
builds and installs whatever the checkout holds, so its owner, and anyone who can push to
the branch it follows, can run code as root on the host.

**Signed upgrades.** To install only commits you signed, set this in the checkout, as its
owner:

```bash
git -C /srv/netmore config netmore.verifySignatures true
```

A commit `git verify-commit` does not accept, with the owner's GnuPG keyring or
`gpg.ssh.allowedSignersFile` for SSH signatures, is then not installed: it is recorded as
a failed upgrade (`netmore doctor` reports it) and skipped until a newer commit appears.
This covers `make upgrade TO=…` too, so a revert to a commit from before you signed needs
the setting removed for that run.

### systemd service

The unit is `Type=notify`: `systemctl start` returns once capture and log following are
running, and `systemctl status netmore` shows what NetMore is doing:

```
     Active: active (running) since Thu 2026-11-19 08:53:06 UTC; 2h ago
     Status: "capturing on eth0: 1843022 packets, 3 sessions, 0 dropped"
```

- **Watchdog.** `WatchdogSec=2min`. NetMore pings systemd only while its capture loop
  keeps turning, so a stuck pipeline is aborted and restarted (`Restart=on-failure`),
  with a dump of every goroutine in the journal (`journalctl -u netmore`).
- **Sandbox.** It runs as root, but limited to the capabilities it needs
  (`CAP_NET_RAW`, `CAP_NET_ADMIN`, and `CAP_DAC_READ_SEARCH` for auth logs owned by
  `syslog:adm`). The filesystem is read-only except `/var/lib/netmore`,
  `/var/log/netmore` and the fail2ban socket, `/etc/shadow` and `/etc/gshadow` are hidden,
  and devices, IPC, kernel tunables, namespaces and system calls are restricted. Memory
  is capped at 1 GB (`MemoryMax=`). `systemd-analyze security netmore` rates it 2.7 ("OK").
  `fail2ban-client`, `journalctl`, `ban.command` and `command` notifiers run under the
  same limits; put overrides in `sudo systemctl edit netmore` (a drop-in, which upgrades
  never touch).
- **Environment.** `/etc/netmore/netmore.env` is read for `${VAR}` references in the
  config, e.g. `NTFY_TOKEN=…`. Keep it mode 0600: systemd reads it as root, and
  `netmore doctor` warns when other users can read it or the config. Commands run by
  hand (`sudo netmore show`, `test-notify`, `check-config`) read the `netmore.env` next
  to the config themselves, for variables not already set; they refuse one that another
  user owns or can write.
- **Stopping** flushes running scans as reports and delivers pending notifications
  (`TimeoutStopSec=30s`).
- **Logs.** `/var/lib/netmore/events.jsonl` and `/var/log/netmore/bans.log` are rotated
  monthly by `/etc/logrotate.d/netmore` (`copytruncate`, so NetMore needs no signal).
  A tmpfiles.d entry recreates `/var/log/netmore/bans.log` at boot: fail2ban refuses to
  start – with all its jails – while a jail's log file is missing.
- **Checks.** At startup and every hour NetMore runs the `netmore doctor` checks, logs
  what stops it from working and notifies new problems (`doctor` in the config).

### Banning

NetMore does not manage firewall rules itself: it asks the blocking system the host
already runs. Bans are triggered by the event kinds in `ban.on` (default `scan_report`,
`ssh_bruteforce`; add `scan_alert` to ban while a scan is still running) at or above
`ban.min_severity` (default `medium`) and go to every enabled backend. Successful logins
never cause bans.

A raw probe can carry any source address, so three forged SYN packets would otherwise
ban whatever address they name (your router, your resolver, you) and, with
`crowdsec.share`, report it to CrowdSec. With `ban.require_handshake` (the default) a
scanner is banned only once it completed a TCP handshake with this host, acknowledging
the host's SYN-ACK, which a forged address cannot do. Connect scans (`-sT`), version
detection and NSE complete handshakes; plain `-sS`, `-sF`, `-sA` and `-sU` scans are
reported with `not banned: no TCP handshake` but not banned. sshd logs only completed
connections, so brute force always bans, and a scanner that comes back (`scan_return`) is
banned for a connection that carried data or reached SSH.

Addresses in `allowlist`, the host's own addresses, its gateways (every route's next hop)
and DNS resolvers (`/etc/resolv.conf` and systemd-resolved's upstream servers, refreshed
every minute), loopback and addresses that name no host (`0.0.0.0`, `::`, multicast,
`255.255.255.255`) are never banned, and neither are addresses the backend's own admin
settings exempt: the netmore jail's `ignoreip` and CrowdSec's parser whitelists (both are
otherwise bypassed by direct ban requests). These backend exemptions stop that backend's
ban only: the other backends still ban, and the events are notified as usual.

An IPv6 source can switch to any address of its /64, so its ban covers the network
(`ipv6_prefix`) as well as the address, and another address of it that triggers a ban later
is banned too. The network is left out, with the reason in the event's actions, when it
overlaps the allowlist, the host's own addresses, gateways or resolvers, the jail's
`ignoreip` or a CrowdSec whitelist. Where unrelated hosts share a /64 (some providers hand
out single addresses of one), set `ipv6_prefix: 128`.

Bans run beside detection, one at a time, so a slow backend never holds up capture or SSH
alerts. An event waits up to 5 s for its ban and then goes out with `ban pending`; the
`ban` event is stored once the backend answers. (`fail2ban.on`, `fail2ban.min_severity`
and `fail2ban.recheck` from earlier versions still work.)

#### fail2ban

fail2ban owns ban time, unbanning, recidive and the firewall backend. Install the shipped
jail, filter and action:

```bash
sudo make install-fail2ban && sudo fail2ban-client reload
```

Then set `fail2ban.enabled: true`. Modes:

- `client` (default) – runs `fail2ban-client set netmore banip <ip>`, then `banip` for an
  IPv6 source's network; immediate, needs root (the fail2ban socket is root-only). Ban
  actions that cannot block a network, such as `nftables` before fail2ban 1.1 (its sets
  lack `flags interval`) or the `ipset` ones, log that failure in fail2ban's own log; the
  address stays banned. Actions that hand the address to `iptables -s`
  (`iptables-multiport`, `iptables-allports`, `netmore-iptables-raw`) block networks.
- `log` – appends `… netmore[pid]: BAN <ip> kind=… reason="…"` to
  `/var/log/netmore/bans.log`, which the `netmore` jail watches. Works when NetMore runs
  unprivileged. It bans addresses only.
- `both` – both of the above.

The jail (`/etc/fail2ban/jail.d/netmore.conf`) uses `maxretry = 1`, `bantime = 1d` and the
distribution's `banaction_allports` (nftables on Debian, firewalld on Fedora/RHEL, …).
Put your changes in `/etc/fail2ban/jail.d/netmore.local`, which NetMore never touches;
an older `netmore.local` installed by NetMore is removed if unchanged, otherwise it is
kept and now acts as your overrides.

The jail's `bantime` decides how long fail2ban bans; `ban.duration` applies only to
CrowdSec and `ban.command`, and fail2ban never sees it. To ban for a year:

```ini
# /etc/fail2ban/jail.d/netmore.local
[netmore]
bantime = 365d
```

then `sudo fail2ban-client reload netmore`. `netmore doctor` warns when `ban.duration` is
set but fail2ban is the backend that ignores it. fail2ban 0.11 and later restore unexpired
bans after a restart whatever `dbpurgeage` says; 0.10 deletes bans older than
`dbpurgeage` (1d) from its database and forgets them on restart, so there also set
`dbpurgeage` under `[Definition]` in `/etc/fail2ban/fail2ban.local` (the doctor checks).

On Docker, rootful Podman and Kubernetes hosts a ban in `INPUT` (or nftables' `input`
hook, UFW, firewalld) does not stop traffic forwarded to published ports and NodePorts.
`netmore doctor` detects this and prints the override, e.g. for nftables:

```ini
# /etc/fail2ban/jail.d/netmore.local
[netmore]
chain     = f2b-netmore
protocol  = tcp, udp
banaction = nftables[type=allports, chain_hook=prerouting, blocktype=drop]
```

or, without nftables, the shipped raw-table action (`banaction = netmore-iptables-raw`,
`chain = PREROUTING`, `protocol = all`). Restart fail2ban after changing a ban action.
Kubernetes in IPVS mode needs neither (IPVS runs after `INPUT`); Cilium handles service
traffic in eBPF before netfilter, so block there.

#### CrowdSec

NetMore posts its bans to the CrowdSec Local API as a machine, so CrowdSec's bouncers
enforce them (on this host and, with a shared LAPI, across the fleet):

```bash
sudo cscli machines add netmore --auto -f /etc/netmore/crowdsec.yaml
```

```yaml
crowdsec:
  enabled: true
  credentials: /etc/netmore/crowdsec.yaml
```

Decisions last `ban.duration` (24h) and appear as scenario `netmore/<kind>`
(`cscli decisions list`); an IPv6 source's network is a `Range` decision next to the `Ip`
one. They count as manual decisions, which CrowdSec's console only
shares with CrowdSec Central if you enabled `share_manual_decisions`; `crowdsec.share:
true` sends them as alerts instead (shared per `share_custom`). Use a machine of its own –
not the agent's `local_api_credentials.yaml` – and make sure a bouncer is running
(`netmore doctor` checks both). Containers and Kubernetes pods set `NETMORE_CROWDSEC=true`,
`NETMORE_CROWDSEC_URL`, `NETMORE_CROWDSEC_LOGIN` and `NETMORE_CROWDSEC_PASSWORD`.

#### Any other firewall

`ban.command` runs a program (no shell) for every ban, with `{ip}`, `{net}` (an IPv6
source's network, else the address), `{family}` (`ipv4`, `ipv6`), `{kind}`, `{reason}`,
`{duration}` and `{seconds}` substituted:

```yaml
ban:
  command: [csf, -td, "{net}", "{seconds}", "netmore {kind}"]          # CSF/LFD
  # command: [firewall-cmd, "--add-rich-rule=rule family={family} source address={net} drop", "--timeout={seconds}"]
  # command: [ipset, add, netmore, "{net}", timeout, "{seconds}", -exist]   # a hash:net set
```

`{ip}` alone bans the address only, which an IPv6 source can step around.

Under the systemd unit the filesystem is read-only: tools that write state (CSF writes
`/etc/csf` and `/var/lib/csf`) need `ReadWritePaths=` in `sudo systemctl edit netmore`.

### Privileges

Capture needs root or `CAP_NET_RAW` + `CAP_NET_ADMIN`; reading auth logs needs root or the
`adm` group (the journal: `systemd-journal`); `fail2ban` `client` mode needs root. The
systemd unit runs as a restricted root (see above). To run without root:

```bash
sudo make install-unprivileged && sudo systemctl restart netmore
```

This creates a `netmore` system user in `adm` and `systemd-journal`
(`/usr/local/lib/sysusers.d/netmore.conf`), lets it read `/etc/netmore`, hands the
tmpfiles.d entry for the ban log to it (`/etc/tmpfiles.d/netmore.conf`), and adds a drop-in
(`/etc/systemd/system/netmore.service.d/unprivileged.conf`) that runs the service as that
user with only the two capture capabilities; systemd hands `/var/lib/netmore` and
`/var/log/netmore` over to it. Set `fail2ban.mode: log` first. Delete the drop-in and
restart to run as root again.

[SECURITY.md](SECURITY.md) describes what NetMore trusts, how the service, the install,
the upgrades and the parsers are hardened, and what is left to you.

### Docker

The image watches the host it runs on, so it shares the host's network stack and reads
the host's logs:

```bash
echo "NETMORE_NTFY_TOPIC=netmore-$(openssl rand -hex 8)" > netmore.env
```

```bash
docker compose up -d
```

```bash
docker compose exec netmore netmore stats
```

[`compose.yaml`](compose.yaml) runs it with `network_mode: host`, a read-only root
filesystem and only `NET_RAW`, `NET_ADMIN` and `DAC_READ_SEARCH`, and mounts:

| Host | Container | Why |
|---|---|---|
| `/var/log` (read-only) | `/var/log` | `auth.log` / `secure`, or the journal in `/var/log/journal` |
| `/etc/machine-id` (read-only) | `/etc/machine-id` | `journalctl` finds the host's journal by its machine ID; without it, journald hosts show no SSH activity |
| `/etc/localtime` (read-only) | `/etc/localtime` | syslog and ban-log timestamps are local time |
| `/var/log/netmore` | `/var/log/netmore` | the ban log for the host's fail2ban |
| volume `data` | `/var/lib/netmore` | the event store |

Hosts with only a volatile journal (`/run/log/journal`), MaxMind databases and your own
config file have commented-out mounts in `compose.yaml`; remove the `/etc/machine-id`
mount on hosts without systemd.

The image's default config ([`contrib/docker/netmore.yaml`](contrib/docker/netmore.yaml))
takes its settings from `netmore.env`:

| Variable | Default | Meaning |
|---|---|---|
| `NETMORE_NTFY_TOPIC`, `NETMORE_NTFY_URL`, `NETMORE_NTFY_TOKEN` | – | ntfy alerts |
| `NETMORE_INTERFACES` | default-route interface | YAML list, e.g. `[eth0]`. Avoid `[any]`: it also captures every container bridge |
| `NETMORE_ALLOWLIST` | – | YAML list, e.g. `[192.0.2.0/24, 203.0.113.7]` |
| `NETMORE_FAIL2BAN` | `false` | `true` writes bans to `/var/log/netmore/bans.log` |
| `NETMORE_CROWDSEC`, `NETMORE_CROWDSEC_URL`, `NETMORE_CROWDSEC_LOGIN`, `NETMORE_CROWDSEC_PASSWORD` | `false`, `http://127.0.0.1:8080` | bans through a CrowdSec LAPI |
| `NETMORE_HOSTNAME` | host's name | name in notifications |
| `NETMORE_SSH_SOURCE` | `auto` | `auto`, `file` or `journald` |
| `NETMORE_NOTIFY_MIN_SEVERITY` | `medium` | |
| `NETMORE_GEOIP_CITY_DB`, `NETMORE_GEOIP_ASN_DB` | – | paths under a mounted `/usr/share/GeoIP` |
| `NETMORE_LOG_LEVEL`, `NETMORE_LOG_FORMAT` | `info`, `text` | |

For anything else (other notifiers, detection tuning) mount your own file over
`/etc/netmore/netmore.yaml`; it can still reference variables from `netmore.env`.

The image has no `fail2ban-client`, so fail2ban runs on the host in `log` mode: run
`sudo make install-fail2ban` there, set `NETMORE_FAIL2BAN=true`, and the host's `netmore`
jail bans whatever the container writes to `/var/log/netmore/bans.log`.

`make docker` builds `netmore:<version>`. The image also runs the other commands, e.g.
offline analysis:

```bash
docker run --rm -v "$PWD:/data:ro" netmore analyze -r /data/capture.pcap --summary
```

On SELinux hosts the compose file disables labelling for the container
(`label=disable`) rather than relabelling `/var/log`, whose labels other services depend
on.

#### Web frontend

[`docker-compose.frontend.yml`](docker-compose.frontend.yml) adds an optional, read-only
web view of the event store: counts, an activity chart and the busiest sources for a time
window, the events grouped by day with filters by kind and severity, each event with its
reconstruction, and each source's verdict, timeline and latest scan – what
`netmore stats` and `netmore show` print. It works on a phone and follows the system's
dark mode. It needs a password:

```bash
echo "NETMORE_WEB_PASSWORD=$(openssl rand -base64 24)" > netmore-web.env && chmod 600 netmore-web.env
```

```bash
docker compose -f compose.yaml -f docker-compose.frontend.yml up -d
```

It listens on the host's `127.0.0.1:9180` only. From your own machine, tunnel to it and
open http://127.0.0.1:9180 (any user name, the password from `netmore-web.env`):

```bash
ssh -N -L 9180:127.0.0.1:9180 your-server
```

`netmore-web` is a separate static binary in an image with nothing else in it. It runs
unprivileged, with no capabilities, on a bridge network, and reads the data volume
read-only: it cannot change anything, and its pages carry no JavaScript. It speaks plain
HTTP, so to reach it without a tunnel keep it on loopback behind a TLS reverse proxy, or
set `NETMORE_WEB_ADDR` (in `.env` or the shell) to a VPN address such as
`100.64.0.7:9180` – never `0.0.0.0`, since Docker publishes ports past UFW and firewalld.
[SECURITY.md](SECURITY.md#web-frontend) lists how it is hardened.

Without Docker, `CGO_ENABLED=0 go build ./cmd/netmore-web` builds it; run it as a user
that can read `/var/lib/netmore` but not write it, with `-store`, `-listen` and
`-password-file` (`netmore-web -h`).

### Podman

[`contrib/podman/netmore.container`](contrib/podman/netmore.container) is a Quadlet unit
for RHEL, Fedora and other Podman hosts: the same host network, capabilities and mounts
as the compose file, `SecurityLabelDisable=true`, and settings from
`/etc/netmore/netmore.env` (create it first; Podman refuses to start without it). Copy
it to `/etc/containers/systemd/` and `systemctl daemon-reload`.

### Kubernetes

[`contrib/kubernetes/netmore.yaml`](contrib/kubernetes/netmore.yaml) runs NetMore as a
DaemonSet on every node (control plane included): `hostNetwork`, the node's `/var/log`,
journal machine ID and time zone, `/var/lib/netmore` and `/var/log/netmore` on the node,
only `NET_RAW`, `NET_ADMIN` and `DAC_READ_SEARCH`, and the runtime's default seccomp
profile. The namespace is labelled for
privileged pods (Pod Security Admission). Settings come from the `netmore-settings`
ConfigMap and an optional `netmore-env` Secret with the same `NETMORE_*` variables. Bans
go to the node's fail2ban in `log` mode, or to an in-cluster CrowdSec LAPI. Pod and
service networks that probe nodes legitimately (Prometheus, health checks) belong in
`NETMORE_ALLOWLIST`; MetalLB or kube-vip addresses that are not on an interface belong in
`local_addresses`.

### Log shippers

`/var/lib/netmore/events.jsonl` holds every event as one JSON object per line (`id`,
`time`, `kind`, `severity`, `host`, `source`, `title`, `summary`, `details`, `origin`,
`actions`, `scan`, `ssh`, `followup`, `ban`, `past`, `scanned`; a few KB each). [`contrib/logging`](contrib/logging) has
ready configurations – each validated with the shipper itself where it has a checker:

| Shipper | File |
|---|---|
| Filebeat, Elastic Agent | [`filebeat.yml`](contrib/logging/filebeat.yml) |
| Fluent Bit | [`fluent-bit.yaml`](contrib/logging/fluent-bit.yaml) |
| Fluentd, fluent-package, td-agent | [`fluentd.conf`](contrib/logging/fluentd.conf) |
| Vector | [`vector.yaml`](contrib/logging/vector.yaml) |
| Grafana Alloy (Promtail's successor), Loki | [`config.alloy`](contrib/logging/config.alloy) |
| OpenTelemetry Collector | [`otelcol.yaml`](contrib/logging/otelcol.yaml) |
| Splunk Universal Forwarder | [`splunk-inputs.conf`](contrib/logging/splunk-inputs.conf), [`splunk-props.conf`](contrib/logging/splunk-props.conf) |
| Datadog Agent | [`datadog.yaml`](contrib/logging/datadog.yaml) |
| Wazuh / OSSEC | [`wazuh-ossec.conf`](contrib/logging/wazuh-ossec.conf), [`wazuh-rules.xml`](contrib/logging/wazuh-rules.xml) |
| rsyslog, syslog-ng (to a SIEM) | [`rsyslog.conf`](contrib/logging/rsyslog.conf), [`syslog-ng.conf`](contrib/logging/syslog-ng.conf) |
| Amazon CloudWatch agent | [`cloudwatch.json`](contrib/logging/cloudwatch.json) |
| Google Cloud Ops Agent | [`google-ops-agent.yaml`](contrib/logging/google-ops-agent.yaml) |

Vector, Alloy, the OpenTelemetry Collector, Fluentd, the Datadog Agent, Splunk UF and
Ubuntu's rsyslog run as their own users, which cannot read `/var/lib/netmore` (mode
0750). `netmore doctor` notices a shipper configured for NetMore's events that cannot read
them and prints the `setfacl` commands that grant it access (including a default ACL, so
rotated files stay readable). With `log.format: json` NetMore's own log lines in the
journal are JSON too, for shippers that read the journal.

## Running alongside other software

NetMore never edits another program's configuration. Instead, `netmore doctor` (run by
`make install`, at startup and hourly by the service) checks the software around it and
reports what stops NetMore from working, naming the file or service responsible and the
fix:

```bash
sudo netmore doctor
```

```
WARN  fail2ban   The netmore jail is disabled by /etc/fail2ban/jail.d/zz-local.local (enabled = false), so NetMore's bans fail.  [fail2ban.jail-missing]
      fix: Set enabled = true in the [netmore] section of /etc/fail2ban/jail.d/zz-local.local, or remove that line.
```

It exits 1 when it finds a problem (`-json` for machine-readable output). The service
logs each problem as a warning and sends one `setup_warning` notification for new ones;
an unchanged problem is notified again after a week at the earliest, and a network check
must fail twice in a row first. What it checks:

| Software | Checks |
|---|---|
| fail2ban | installed and running; the netmore jail exists (or which file disables it); its log file exists (fail2ban will not start without it); `maxretry`, `logpath` and `backend` that ignore NetMore's ban log; actions that only notify; a ban action whose tool (iptables, nft) or service (UFW, firewalld) is missing; the socket hidden from the sandbox; a short `bantime`; a `ban.duration` that fail2ban ignores (the jail's `bantime` decides; INFO when CrowdSec or `ban.command` still uses it); on fail2ban 0.10 and older, a `bantime` longer than `dbpurgeage`, which a restart forgets. `fail2ban-client -d` shows the effective jail, the INI files show who set what |
| UFW, firewalld, nftables, iptables, CSF, Shorewall | bans on a firewall that is off; `nftables.service` with `flush ruleset`, firewalld's iptables backend, CSF, Shorewall and saved iptables rules that wipe fail2ban's rules on reload; UFW's outgoing policy when alerts cannot get out |
| Docker, Podman, Kubernetes (kube-proxy iptables/IPVS, Cilium, Calico, k3s, RKE2, microk8s) | bans that do not reach forwarded traffic; XDP programs in front of packet capture; capture interfaces off the default route (`docker0`, `cni0`, `kube-ipvs0` are never picked automatically) |
| CrowdSec | the LAPI login; a bouncer that actually pulls decisions; the firewall bouncer's `iptables_chains`/`nftables_hooks` on forwarding hosts (`*.yaml.local` included); reuse of the agent's credentials |
| sshd, rsyslog, syslog-ng, journald | an auth log nobody writes any more (syslog removed, forwarding only); no log source at all; journal permissions and `Storage=none`; `LogLevel QUIET`; a `SyslogFacility` that writes elsewhere |
| Tailscale SSH, Teleport, Google Cloud IAP | SSH that bypasses sshd; IAP's shared source range missing from the allowlist |
| Outbound proxies and egress firewalls | every notifier endpoint is reachable (through `HTTPS_PROXY` when set; put it in `/etc/netmore/netmore.env`) |
| logrotate | another config that also rotates NetMore's files (logrotate stops on duplicates); NetMore's config removed |
| Log shippers | a shipper configured for NetMore's events whose service user cannot read them |
| systemd | a full copy of the unit in `/etc/systemd/system` that shadows the installed one |
| NetMore's own files | `/etc/netmore`, `netmore.yaml` or `netmore.env` owned or writable by anyone but root (the configuration names commands root runs); `netmore.env` or `netmore.yaml` readable by other users; an upgrade that failed or was refused |

Inside a container (Docker, a Kubernetes pod) the host's services are out of sight, so
only capture, SSH sources, CrowdSec and notifier checks run; a system container that
boots systemd (LXC on Proxmox) is checked like a host.

## Configuration

Everything is in one YAML file; [`netmore.example.yaml`](netmore.example.yaml) lists
every key with its default. `${VAR}` and `${VAR:-default}` are expanded from the
environment and from the `netmore.env` next to the config (the systemd unit reads
`/etc/netmore/netmore.env` too), so secrets need not be in the file. They are expanded
after the file is parsed, so a variable is always one value: a line break or `key: value`
in a secret cannot add settings. A variable that is a whole list setting may hold a flow
list, such as `NETMORE_INTERFACES='[eth0, eth1]'`. Unknown keys are rejected.

The most important settings:

| Key | Default | Meaning |
|---|---|---|
| `interfaces` | first up non-loopback | capture interfaces (`any` on Linux for all) |
| `allowlist` | – | trusted sources: never reported as scanners, never banned, notified only about logins and critical events, subject to `min_severity` |
| `ipv6_prefix` | 64 | IPv6 sources in one prefix this long count as one source and are banned together; 128 keeps each address apart |
| `capture.bpf` | `ip or ip6` | kernel filter; exclude trusted bulk traffic on busy hosts |
| `detection.min_ports` | 10 | distinct ports before plain connections count as a scan |
| `detection.session_idle` | 90s | silence that ends a scan and sends the full report |
| `ssh.source` | auto | `auto` (existing files, else journald), `file`, `journald` |
| `notify.min_severity` | medium | lower-severity events are stored, not sent |
| `notify.cooldown` | 10m | one notification per (kind, source) per cooldown; logins are exempt |
| `notify.scan_progress` | true | send a short alert when a scan starts; the report then arrives silently on targets that delivered it |
| `notify.compact` | false | title and a few lines per notification; `compact` on a target overrides it |
| `ban.on`, `ban.min_severity` | `scan_report`, `ssh_bruteforce`, medium | which events ban their source (`scan_return` bans when a scanner comes back) |
| `ban.require_handshake` | true | ban a scanner only once it completed a TCP handshake, which a forged source cannot |
| `fail2ban.enabled` | false | ban through fail2ban |
| `crowdsec.enabled` | false | ban through a CrowdSec LAPI |
| `ban.command` | – | ban by running a program (CSF, firewalld, ipset, …) |
| `doctor.interval` | 1h | how often the service checks the software around it |
| `followup.enabled` | true | watch scanners after their scan ([What scanners do next](#what-scanners-do-next)) |
| `followup.window` | 168h | how long a scanner stays watched after its latest activity |
| `followup.quiet` | 10m | silence before an address with 2+ entries gets its first verdict |
| `followup.update_interval` | 24h | after that, how often a verdict update sends new entries (if any) |
| `followup.interval` | 10m | how often new entries are stored |
| `followup.max_wait` | 1h | first verdict at the latest this long after the second entry |
| `followup.max_watched` | 50000 | watched addresses kept; the least recently active is dropped first |
| `followup.indexers` | – | extra `reverse_dns` suffixes and `asn` numbers of known indexers |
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
| `email` | `smtp_host`, `from`, `to` | port 587 STARTTLS by default, 465 implicit TLS, `username`/`password`; a server that does not offer STARTTLS is refused (anyone on the path can strip it), except on `localhost`; `starttls: false` sends without encryption |
| `pushover` | `token` (application), `user_key` | priority 1 for critical, −1 below medium; optional `device` |
| `pushbullet` | `token` (access token) | note push; optional `device` (device iden) or `channel` (channel tag) |
| `signal` | `url`, `from`, `to` | through a [signal-cli-rest-api](https://github.com/bbernhard/signal-cli-rest-api) server; `to` takes numbers and `group.…` IDs |
| `matrix` | `url` (homeserver), `token` (access token), `room` | room ID (`!id:server`) or alias (`#name:server`, resolved once); HTML message with `<pre>` block |
| `teams` | `url` | Microsoft Teams Workflows webhook; Adaptive Card coloured by severity |
| `mattermost` | `url` | incoming webhook; optional `channel` override |
| `rocketchat` | `url` | incoming webhook; optional `channel` override |
| `googlechat` | `url` | space webhook (the full URL including `key` and `token`) |
| `zulip` | `url`, `username` (bot email), `token` (API key), `channel` or `to` | channel message under `topic` (default `netmore`), or a direct message to the `to` addresses |
| `pagerduty` | `routing_key` | Events API v2; severity critical/error/warning/info; one `dedup_key` per (host, scan, source), so a scan's alert and report land in one incident; the in-progress alert carries the full summary and the partial reconstruction, and the report joins the same incident |
| `opsgenie` | `token` (API key) | priority P1–P5 from severity, same grouping via `alias`: the in-progress alert carries the full summary and the partial reconstruction, and the report joins the same incident; `url: https://api.eu.opsgenie.com` for the EU region |
| `apprise` | `url`, and `key` or `urls` | an [Apprise API](https://github.com/caronc/apprise-api) server, which reaches 100+ further services; `key` uses its stored configuration, `urls` is stateless; optional `tag`, `markdown: true` |
| `command` | `command` | runs a program (no shell) with the `webhook` JSON on stdin and `NETMORE_TITLE`, `NETMORE_MESSAGE`, `NETMORE_DETAILS`, `NETMORE_SEVERITY`, `NETMORE_KIND`, `NETMORE_SOURCE`, `NETMORE_HOST`, `NETMORE_EVENT_ID` in the environment; a non-zero exit is a failed delivery |

Aliases: `smtp` = `email`, `msteams` = `teams`, `rocket.chat` = `rocketchat`, `google_chat` /
`gchat` = `googlechat`, `exec` = `command`. `url` also overrides the API endpoint of the
hosted services (Pushover, Pushbullet, Telegram, PagerDuty, Opsgenie), e.g. for a proxy.

Every message is rendered from the event's data: the title says which host, who and what,
then comes whether the source is banned, and lines or sections without data are left out.
With `notify.compact` (or `compact: true` on a target) that is a few lines, e.g. the open
ports, the kinds of scan and command, the ban and what the source did before:

```
[HIGH] web1: 203.0.113.9 scanned 1000 ports, 2 open
22/tcp · 80/tcp
SYN, versions, OS detection · nmap -sS -sV -O · took 18s
Banned for 24h via CrowdSec
Previously: 2 scans (nmap, unidentified scanner), 2 SSH probes, 10 HTTP connections
```

When the source was already banned, the title and the ban line say so (`Already banned
before these attempts, at 06:18 for 24h via CrowdSec`), also after a restart; a ban from
while a scan ran reads `Banned during this scan`. fail2ban decides how long its bans last,
so they carry no duration, and one older than a day no longer counts. *Previously* counts
what the address did since its first scan, in the order first seen, for as long as it is
watched (`followup.window`); it needs `followup.enabled`.

Scans by an address that was banned before they began are stored with the action `not
notified: already banned before this scan` and not sent; the verdict lists them as `while
banned`. One that saw open ports is sent, since the ban is evidently not blocking: it may
have been lifted, have run out or cover only some ports.

`webhook` and `command` keep the full `event` JSON.

When a target delivered a scan's `scan_alert`, its `scan_report` follows silently, so the
phone buzzes once per scan: ntfy, Pushover, Gotify, Telegram, Discord and Matrix lower the
priority or suppress the sound, and PagerDuty and Opsgenie fold the follow-up into the same
incident. A target that filtered or failed the alert gets a normal report.

Without `compact`, a message has sections: what the scanner saw, the scan, where it came from
and what the source did before, or the timeline, or how to fix a setup problem. Lists are
capped and messages cut to each platform's limit. The raw nmap-style reconstruction is
delivered by `webhook`, `command`, `pagerduty` and `opsgenie` only; `netmore show` prints it.
A scan's in-progress alert is always short, except on PagerDuty and Opsgenie, whose incident
keeps the first event's body and so gets the full alert. Delivery
is asynchronous with three attempts. SSH logins and critical events have their own queue and
are delivered first, so a flood of other events (for example from forged scanners, each with
its own cooldown) cannot delay or drop them. Text the remote
side chose (user names, requests) cannot mention a channel: mention syntax is neutralised
per platform. On targets that render Markdown (ntfy, Gotify, Discord, Mattermost,
Rocket.Chat, Zulip, Teams, Apprise with `markdown: true`) it cannot form a link or image
either, or close a code block: a word joiner goes into `](`,
`][`, `]:`, after `<` and between backticks. Redirects are followed only within the target's host (and from `http` to
`https` there), since the request carries the target's token in its URL, headers or body.

For an address in `allowlist`, only `ssh_login` and critical events are sent, subject to
`min_severity`. Its other SSH events are still stored with the action `not notified: in
allowlist`, so `stats` and `show` list them; its scans are not recorded. The netmore jail's
`ignoreip` and CrowdSec parser whitelists do not affect notifications: stock configs exempt
whole private ranges, and a LAN host that brute-forces its way in must still be reported.

### Events and severities

| Kind | Severity | Sent by default |
|---|---|---|
| `scan_alert` – scan detected: short heads-up (source, ban; the full summary on PagerDuty and Opsgenie) | medium; high with `-O`/`-sV`/NSE | yes (`notify.scan_progress`) |
| `scan_report` – what the scan did and saw, when it ends | same | yes, unless its source was already banned and it saw no open port |
| `ssh_login` | low; high for root; critical after a brute force or a scan from the same address, at least high from a watched scanner | high and critical ones; low ones only if `min_severity` allows (`ssh.notify_logins: false` sends none) |
| `ssh_bruteforce` | high | yes |
| `ssh_probe` | low; medium if Nmap or part of a scan | stored only (verdicts list them) |
| `ssh_logout` | info | stored only |
| `ban` | that of the triggering event | stored only (the trigger's notification says "banned") |
| `setup_warning` – other software or settings stop NetMore from working | medium | yes, once per new problem |
| `scan_return` – a scanner came back and tried something (once per watch) | high for SSH attempts, medium otherwise; low for known indexers | stored only (the verdict tells it) |
| `scan_verdict` – what a scanner did after its scan: first after `followup.quiet`, then updates every `followup.update_interval` | highest of the entries reported; low for indexers that never tried to log in | yes (never held back by `notify.cooldown`) |
| `scan_followup` – a scanner's later connections (timeline record) | low | stored only |
| `ssh_failures` – failed SSH logins from one address (timeline record / roll-up) | low | stored only |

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

`stats` aggregates the event store (event kinds, top sources, techniques, tools, what
scanners did next, open ports seen by scanners, SSH users tried, countries, logins, bans).
`show <ip>` prints the address's timeline and verdict, then its latest scan
reconstruction (`-all` for every one); `show <event-id>` prints that event. Both read the
rotated `events.jsonl.1` too, and replace control characters in stored text with `?`.
`test-notify` sends a sample alert to every target; `check-config` validates the file;
`doctor` checks the software around NetMore (see
[Running alongside other software](#running-alongside-other-software)).

The event store is append-only JSON lines; the installed logrotate config rotates it
with `copytruncate`.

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
- Raw-packet probes can carry any source address, and only a completed handshake proves
  one. Idle scans (`-sI`) appear to come from the zombie host and decoys (`-D`) are grouped,
  but any scan alert or report can name an innocent address. Such scans are not banned
  unless you set `ban.require_handshake: false`; then put the addresses you cannot afford
  to block (monitoring, upstream routers, your office) in `allowlist`. Packets tunnelled to
  the host (IP-in-IP, 6in4, 4in6) count as their outer protocol: the inner source is never
  read.
- `auth.log` and `secure` hold whatever any local user sends to syslog as `sshd`
  (`logger -t sshd …`), so on hosts with untrusted local users brute-force bans from these
  files can be forged; journald entries cannot (see above).
- SCTP scans (`-sY`/`-sZ`) and nmap's IPv6 OS-detection probe set are not specifically
  recognised. IPv6 port scans are, including probes behind hop-by-hop, routing or
  destination-options headers and fragmented ones.
- `-T3`, `-T4` and `-T5` overlap; they are reported as a probe rate.
- Plain `-sU` already sends nmap's protocol payloads (NTP, SNMP, DNS `version.bind`), so
  UDP traffic alone cannot reveal `-sV`. UDP versions are shown when the same scan also ran
  TCP version detection; a UDP-only `-sU -sV` is reported without the VERSION column.
- Latency is the scanner's kernel turnaround measured at this host, usually lower than the
  RTT nmap prints.
- Follow-ups are matched by exact address: an attacker who scans from one address and
  attacks from another (a botnet, another address of its IPv6 /64) gets two unrelated
  timelines. Scans, SSH brute-force counts and bans do group an IPv6 /64.
- A ban is only as fast as fail2ban: very fast scans (`-T4` SYN sweeps) usually finish
  their port phase before it lands; follow-up version, OS and script probing is cut off.

## Development

```
cmd/netmore         CLI: run, analyze, stats, show, test-notify, check-config, doctor
cmd/netmore-web     read-only web view of the event store (docker-compose.frontend.yml)
internal/packet     decoded packet model
internal/capture    libpcap live capture, pure-Go pcap/pcapng reader, decoder
internal/scan       probe classification, nmap signatures, sessions, report and rendering
internal/sshmon     sshd log parsing, brute-force tracking, file/journald followers
internal/followup   scanner timelines: entries, verdicts, watch timers, known indexers
internal/engine     correlation, severity, bans, enrichment, storage, notification
internal/ban        ban manager and the command backend
internal/netgroup   which source addresses count as one (an IPv6 /64)
internal/crowdsec   CrowdSec LAPI backend
internal/doctor     checks of the software around NetMore (`netmore doctor`)
internal/hostnet    default-route interfaces, virtual/VPN interface names, XDP detection
internal/notify     dispatcher and notifiers (ntfy, chat, push, incident tools, Apprise, command)
internal/jail       fail2ban backend and `fail2ban-client -d` parser
internal/origin     reverse DNS and MaxMind GeoIP/ASN lookup
internal/event      event model and JSONL store
internal/web        netmore-web's server, pages and their hardening
internal/config     YAML config with defaults and validation
internal/sdnotify   systemd readiness, status and watchdog notifications
contrib/            fail2ban jail, filter and action; systemd unit, drop-in, tmpfiles, sysusers;
                    logrotate; Docker config; Podman Quadlet; Kubernetes DaemonSet; log shippers;
                    install/conffile.sh (keeps locally changed files on install and upgrade),
                    install/host.sh (systemctl, netmore doctor and other steps on the host),
                    install/upgrade.sh (make upgrade and netmore-upgrade)
```

```bash
make test
```

`make test` runs the Go tests and the shell tests of the install and upgrade scripts. The
parsers of packets, pcap files, banners, sshd lines and `fail2ban-client -d` output have
fuzz targets; `go test` replays their seeds and any failing input saved under
`testdata/fuzz`, and `go test ./internal/sshmon -run '^$' -fuzz FuzzUserName -fuzztime 1m`
fuzzes one. CI (`.github/workflows/ci.yml`, on pushes to `main` and on pull requests) also
runs gofmt, `go vet`, golangci-lint, `go test -race`, shellcheck, govulncheck, each fuzz target for 30 s,
the Docker build, and `contrib/install/e2e-upgrade.sh`: a real install on the runner's systemd that is upgraded,
rolled back, reverted to a commit older than `make upgrade`, upgraded again by the timer's
service and uninstalled.

The scan tests in `internal/scan/scan_test.go` drive the tracker with synthetic packet
sequences shaped like nmap's; they are the quickest way to try a new detection.
