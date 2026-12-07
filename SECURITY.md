# Security

NetMore runs as root, or as the `netmore` user with `CAP_NET_RAW` and `CAP_NET_ADMIN`. It
parses packets, banners and log lines that anyone on the network or the host can shape,
and it asks the host's firewall to block addresses. This document describes what it
trusts, how each part is hardened, and what is left to the operator.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability reporting
(**Security → Report a vulnerability** on
[github.com/romeq/netmore](https://github.com/romeq/netmore)), not in a public issue.
Include the version (`netmore version`), how NetMore is deployed (systemd as root or
unprivileged, Docker, Podman, Kubernetes) and, where possible, a capture or log line that
triggers the problem. Use documentation addresses (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) instead of real ones.

Fixes land on `main`. Servers pick them up with `sudo make upgrade` or the upgrade timer;
there are no maintained release branches.

## Trust model

| Input | Who controls it | How NetMore treats it |
|---|---|---|
| Packets, including their source address | anyone who can reach the host; raw-packet sources can be forged | parsed defensively, state bounded, payload text cleaned; only a completed TCP handshake proves an address |
| Service banners and request text | the scanner or client | printable ASCII only, cut short |
| sshd log lines | sshd, the client (user names, disconnect messages) and, for syslog files, any local user (`logger -t sshd`) | client text cleaned, the address taken from where sshd writes it; journald entries only from root |
| pcap files given to `netmore analyze` | whoever produced the capture | parsed without libpcap, fuzzed |
| `fail2ban-client -d` output, other programs' config files | the host's admin | parsed defensively; the doctor never changes them |
| Reverse DNS answers | the owner of the scanner's address space | validated by Go's resolver, time-limited |
| Requests to the web frontend (`netmore-web`) | anyone who can reach its port | nothing is read before the password checks out; only `GET`; paths and filters checked against fixed forms (see [Web frontend](#web-frontend)) |
| Notifier endpoints' responses and redirects | the service, or anyone on the path for `http://` targets | redirects to other hosts refused |
| `/etc/netmore/netmore.yaml`, `netmore.env` | root | trusted: they name commands that run as root |
| The git checkout and the branch it follows | the checkout's owner and whoever can push to the branch | trusted: root builds and installs it on upgrade (see [Upgrades](#upgrades)) |

## The systemd service

`contrib/systemd/netmore.service` runs NetMore as a restricted root. `systemd-analyze
security netmore` rates it 2.7 ("OK"). `fail2ban-client`, `journalctl`, `ban.command`,
`command` notifiers and the commands of the service's hourly doctor run inherit every
limit below; `sudo netmore doctor` in a shell does not.

| Setting | Effect |
|---|---|
| `CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_DAC_READ_SEARCH`, `NoNewPrivileges=yes` | capture, and reading auth logs owned by `syslog:adm`; nothing else root can normally do, and no way to gain it through setuid programs |
| `ProtectSystem=strict`, `ReadWritePaths=-/run/fail2ban`, `StateDirectory=`, `LogsDirectory=` | the file system is read-only except `/var/lib/netmore`, `/var/log/netmore` and the fail2ban socket |
| `InaccessiblePaths=-/etc/shadow -/etc/shadow- -/etc/gshadow -/etc/gshadow-` | `CAP_DAC_READ_SEARCH` reads any file; the password hashes are hidden anyway |
| `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `PrivateIPC=yes` | no home directories, a private `/tmp`, no device nodes, no shared IPC objects |
| `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes` | kernel settings, modules, the kernel log, cgroups, the clock and the host name cannot be changed |
| `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `RemoveIPC=yes` | no new namespaces, real-time scheduling, setuid files or personality changes |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET` | only the sockets capture, interface lookup, fail2ban, journald, DNS and notifiers use |
| `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `SystemCallErrorNumber=EPERM` | an allow-list of system calls |
| `UMask=0027`, `StateDirectoryMode=0750`, `LogsDirectoryMode=0750` | events, the ban log and doctor state are not world-readable |
| `Type=notify`, `WatchdogSec=2min` | a capture pipeline that hangs is aborted and restarted |
| `MemoryMax=1G`, `GOMEMLIMIT=800MiB` | a flood that a missed bound lets grow costs NetMore a restart, not the host its memory |

Left out on purpose:

- `MemoryDenyWriteExecute=yes` would break `command` notifiers written in a JIT runtime
  (Node.js, Java). Without one, add it in a drop-in.
- `ProtectProc=invisible` and `ProcSubset=pid` would hide other users' processes from
  `netmore doctor`, which looks for them in `/proc`: the log shippers, and with the
  service unprivileged also fail2ban and sshd.
- `PrivateUsers=yes` would leave the capture capabilities without effect in the host's
  network namespace.
- `IPAddressDeny=` would block notifications and CrowdSec, which may be anywhere.

To tighten further, use a drop-in (`sudo systemctl edit netmore`), which upgrades never
touch:

```ini
[Service]
MemoryDenyWriteExecute=yes
# Only the addresses your notifiers, CrowdSec and DNS resolver use, if
# they are fixed (these take addresses, not names):
IPAddressDeny=any
IPAddressAllow=localhost 192.0.2.10
```

### Running unprivileged

`sudo make install-unprivileged` adds `contrib/systemd/unprivileged.conf`: the service
runs as the `netmore` system user with only `CAP_NET_RAW` and `CAP_NET_ADMIN` (ambient),
reads sshd logs through the `adm` and `systemd-journal` groups, and loses
`CAP_DAC_READ_SEARCH`. fail2ban's socket is root-only, so bans go through the ban log
(`fail2ban.mode: log`). This is the strongest setup: a flaw in a parser then gives an
attacker a user that can capture packets and read logs, not root.

With the service unprivileged, the `netmore` user owns `/var/lib/netmore` and
`/var/log/netmore`, so nothing that runs as root writes through a path in them that the
user could replace with a symlink:

- `netmore-upgrade` keeps its state and lock in `/var/lib/netmore-upgrade`, which only
  root can write to. It refuses to run if that directory is a symlink or writable by
  anyone else, and the doctor reads the old `/var/lib/netmore/upgrade.state` only if it
  is a regular file.
- `make install` creates a missing `bans.log` with `install`, which replaces a symlink,
  instead of `touch`, which would create the file it points to.
- The doctor's state (`doctor.json`) is written to a new file with a random name and
  renamed into place.

## Containers

The image and the deployment files share the host's network stack and read its logs, so
they are not isolated from the host the way an ordinary service container is. Within that:

- **Docker / Compose** (`compose.yaml`): `cap_drop: [ALL]` plus `NET_RAW`, `NET_ADMIN`,
  `DAC_READ_SEARCH`; `no-new-privileges`; a read-only root file system with a tmpfs
  `/tmp`; `/var/log`, `/etc/machine-id` and `/etc/localtime` mounted read-only; Docker's
  default seccomp profile. `label=disable` keeps SELinux from relabelling the host's
  `/var/log`, whose labels other services rely on.
- **Podman** (`contrib/podman/netmore.container`): the same capabilities, `NoNewPrivileges`,
  `ReadOnly`, read-only mounts and `SecurityLabelDisable` for the same reason.
- **Kubernetes** (`contrib/kubernetes/netmore.yaml`): `readOnlyRootFilesystem`,
  `allowPrivilegeEscalation: false`, all capabilities dropped but the three, the
  runtime's default seccomp profile, no service account token, no service links. The
  namespace allows privileged pods because `hostNetwork` and `hostPath` need it.
- **Image** (`Dockerfile`): Debian slim with only `ca-certificates`, libpcap, systemd (for
  `journalctl`), `tini` and `tzdata`; a PIE binary; an empty `/etc/machine-id`, so containers never share
  one; `tini` reaps the child processes NetMore starts.

## Installation

| Path | Mode | Notes |
|---|---|---|
| `/etc/netmore` | 0750 | group `netmore` when unprivileged |
| `/etc/netmore/netmore.yaml` | 0640 | created from the example only if missing |
| `/etc/netmore/netmore.env` | 0600 | created empty if missing; systemd reads it as root |
| `/var/lib/netmore`, `/var/log/netmore` | 0750 | `events.jsonl`, `doctor.json`, `bans.log` 0640 |
| `/var/lib/netmore-upgrade` | 0755, root | upgrade state and lock, created by the first upgrade |

- Installed files you changed, and files that are symlinks (for example ones Ansible or
  Puppet manage), are kept rather than overwritten; the new version is put next to them
  in `/usr/local/share/netmore/dist`.
- `netmore doctor` (run by `make install`, at startup and hourly) warns about NetMore's
  own files as well:
  - `config.writable`: `/etc/netmore`, `netmore.yaml` or `netmore.env` is owned by a user
    other than root, or writable by a group other than root or by everyone. The
    configuration names commands root runs (`ban.command`, `command` notifiers,
    `fail2ban.client`, `ssh.journalctl`), so whoever can change it can run commands as
    root.
  - `config.secrets-readable`: `netmore.env` or `netmore.yaml` is readable by every user,
    or by a group other than root and `netmore`.
  - `upgrade.failed`: an upgrade failed or was refused (below).

## Upgrades

`make upgrade`, `netmore-upgrade` and its timer build and install whatever the checkout
holds, as root. That makes the checkout's owner, and anyone who can push to the branch it
follows, able to run code as root on every server that upgrades from it. The upgrade:

- runs git as the checkout's owner (`runuser`), so root never writes into `.git` and
  fetches use that user's SSH keys; the few read-only git commands root runs itself
  refresh nothing;
- refuses a checkout with local changes, and a branch with local commits its upstream does
  not have;
- refuses versions older than `5c94c59`, whose `make install` overwrote changed files;
- has the new version's `check-config` accept the installed configuration before anything
  is installed, and puts the previous version back when the service does not start or
  stops within 10 seconds;
- records failures for `netmore doctor`, which notifies them, and skips a failed commit
  until a newer one appears.

**Signed upgrades.** To install only commits signed by you, set in the checkout, as its
owner:

```bash
git -C /srv/netmore config netmore.verifySignatures true
```

A commit that `git verify-commit` does not accept is then not installed, also with
`TO=`; it is recorded as a failed upgrade. Verification uses the checkout owner's
GnuPG keyring, or `gpg.ssh.allowedSignersFile` for SSH signatures. With GnuPG any key in
that keyring passes unless you set `gpg.minTrustLevel` (for example `fully`), so keep
only the keys you trust there, or use an allowed-signers file. Only the commit to be
installed is checked: a signature vouches for its whole tree.

The upgrade service (`netmore-upgrade.service`) is not sandboxed: it installs files under
the prefix and `/etc` and restarts `netmore.service`.

## Untrusted input

**Packet decoding** (`internal/capture`):

- A tunnelled packet (IPv4-in-IPv4, 6in4, 4in6, 6in6) counts as its outer protocol. The
  inner source is never read, since anyone could set it and the host's stack never
  accepted that packet.
- IPv6 packets with IPv4-mapped addresses are dropped: they are not valid on the wire and
  would name an IPv4 host that sent nothing.
- IPv6 hop-by-hop, routing and destination options headers are skipped as the host's stack
  skips them, within the packet's length; ICMP errors are parsed the same way, at most 8
  headers deep.
- Payloads are cut to the snap length (1024 bytes by default) and at most 1024 bytes of
  each direction of a flow are kept.
- Only the goroutine that reads the libpcap handle touches it: gopacket's `Stats` would
  otherwise pass a freed handle to C.

**Scan tracking** (`internal/scan`): at most 100 000 sources, 500 000 flows and ICMP
probes, and 1 048 576 targets and port records (262 144 per source). When the records run
out, sources that never became scanners are dropped first, then the largest running scan
is reported early. Full-table collections run at most once a second, so a flood cannot
trigger one per packet. Decoy matching compares at most 1024 live sessions, remembers at
most 1024 finished ones and lists at most 32 decoys. Service names, versions and requests
taken from payloads are printable ASCII and cut short. The engine remembers the scans and
bans of at most 100 000 sources, for 24 hours.

**sshd logs** (`internal/sshmon`):

- The client picks its user name, and sshd logs it with spaces. A name such as
  `x from 203.0.113.50 port 22` cannot move a failure to that address: the address sshd
  appended last is the one parsed.
- Control characters, bidirectional overrides and invalid UTF-8 in user names and client
  messages are replaced with `?` before they reach the store, terminals or notifications.
- From journald, only entries logged by root count (`_UID` 0, which journald takes from
  the kernel), except logouts, which the user's session process logs. Any local user can
  log as `sshd`.
- `message repeated N times` counts are capped at 65 536.
- Lines longer than 64 KiB (files) or 1 MiB (journal) are skipped instead of stopping the
  follower.
- A link-local address loses its zone (`fe80::1%eth0`), so the allowlist and the host's
  own addresses still apply to it.
- At most 10 000 sources and 20 000 unfinished connections are tracked; when either is
  full, the least recently active tenth is forgotten. Per source, at most 256 failure
  timestamps (one per second) and 64 user names of at most 64 bytes are kept. Any local
  user can write such lines to a syslog file, so without these caps a flood would exhaust
  memory.

**Other parsers.** `fail2ban-client -d` output is parsed with lists nested at most 32
deep, since a stack overflow cannot be recovered. pcap and pcapng files are read by
gopacket's pure-Go reader, not libpcap.

**Reverse DNS** (`internal/origin`): Go's resolver drops names that are not valid domain
names. Lookups may take a fifth of the engine's time, since a scanner can make each one
hit the timeout; beyond that they are skipped, and the result is not cached. At most
20 000 answers are cached.

**Fuzzing.** `FuzzDecode`, `FuzzReadFile`, `FuzzTracker`, `FuzzParseBanner`,
`FuzzParseLine`, `FuzzUserName` and `FuzzParseDump` cover these parsers. Besides not
panicking, they check what the rest of NetMore relies on: consistent addresses and
protocols, no tunnelled transport headers, bounded payloads, printable client text.

## Bans

- Only proven sources are banned (`ban.require_handshake`, on by default): a scanner that
  acknowledged the host's SYN-ACK, which an off-path sender of forged packets never sees,
  or a source sshd logged, since sshd logs only completed connections. Otherwise three
  forged SYNs could ban, and with `crowdsec.share` report, any address.
- Never banned: addresses in `allowlist`, the host's own addresses, its gateways and DNS
  resolvers (read from the routing table, `/etc/resolv.conf` and systemd-resolved every
  minute), loopback, and addresses that name no host (`0.0.0.0`, `::`, multicast,
  `255.255.255.255`), which probes can be spoofed from. The netmore jail's `ignoreip` and
  CrowdSec's parser whitelists are honoured too, although direct ban requests would bypass
  them.
- Successful logins never cause bans.
- Bans run on their own goroutine, one at a time, with at most 256 waiting, so a slow or
  hung backend delays bans only, never capture or SSH alerts.
- An address is banned once per `ban.recheck` and per hour.
- `ban.command` runs without a shell; each placeholder is substituted within one argument,
  and line breaks are removed from `{reason}`. If you wrap it in `sh -c`, pass the
  placeholders as arguments (`[sh, -c, 'ipset add netmore "$1"', sh, "{ip}"]`) instead of
  pasting them into the script. It is killed after `ban.command_timeout`, and a child it
  leaves running cannot hold NetMore up.
- In each ban-log line the reason has its line breaks replaced with spaces and its double
  quotes with single ones, and the shipped fail2ban filter takes the address right after
  `BAN`, so text after it cannot name another address.

## Notifications and secrets

- Put tokens in `/etc/netmore/netmore.env` and refer to them as `${VAR}` in the config.
- HTTP errors are reported with the URL removed, and target URLs and headers are never
  logged: many carry tokens (Telegram bots, Slack and Discord webhooks).
- Redirects are followed only within the target's host, or from `http` to `https` on it,
  at most 5 times, without a `Referer`. To another host, Go would forward custom headers,
  resend the body on 307/308 and send the old URL, token included, as `Referer`. The
  CrowdSec client follows no redirects.
- Text the remote side chose (user names, requests) cannot mention a channel: mention
  syntax is neutralised per platform (`allowed_mentions` for Discord; escaping for Slack
  and Google Chat; a word joiner after `@` for Telegram, Matrix, Mattermost, Rocket.Chat
  and Zulip). On targets that render Markdown it cannot form a link or image whose text
  hides where it leads, an autolink, or a code fence: a word joiner goes into `](`, `][`
  and `]:`, after `<` and between backticks, and inside the reconstruction's code block
  between backticks.
- Email with `starttls` (the default on ports other than 465) refuses a server that does
  not offer STARTTLS, since anyone on the path can strip it from the greeting; only a
  relay on `localhost` may go without. `starttls: false` sends in plaintext.
- Requests time out after 15 seconds, at most 256 notifications wait in the queue, and a
  cooldown per kind and source keeps one noisy source from flooding a phone. Forged
  sources each get a cooldown of their own, so SSH logins and critical events have a
  separate queue of 64 and delivery goroutine: a flood can fill the main queue without
  delaying or dropping them. At most 10 000 sources are remembered for the cooldown.
- `command` notifiers get the event as JSON on stdin and as `NETMORE_*` variables (NUL
  bytes removed); at most 512 bytes of their output are kept.
- The CrowdSec client verifies TLS certificates unless `insecure_skip_verify` is set;
  `ca_file` trusts a private CA instead.

`ban.command` and `command` notifiers inherit the service's environment, so they see
every variable in `netmore.env`. Use only programs you trust there.

## Local files and terminal output

- The event store is JSON lines, so stored text cannot break a record.
- `netmore show` and `netmore stats` replace control characters and bidirectional
  overrides with `?`, so old stores, or ones written by whoever can write
  `/var/lib/netmore`, cannot send escape sequences to your terminal.
- `netmore doctor` only reads. It names the file or service responsible for each finding
  and how to fix it, and never edits another program's configuration.

## Web frontend

`netmore-web` ([`docker-compose.frontend.yml`](docker-compose.frontend.yml)) shows the
event store in a browser. The store quotes scanners and SSH clients, so every page is
built from text an attacker chose; and the frontend is a service on the host NetMore
watches, so scanners find it too.

**Reaching it.**

- Every request needs the password (HTTP basic auth, any user name): pages, the
  stylesheet, error pages. It must have at least 16 characters, or `netmore-web` does not
  start, and is compared as a SHA-256 hash in constant time.
- Failed logins draw from a bucket of 10 that refills one every 6 seconds. While it is
  empty every login is refused with 429, the right one too, so a guesser cannot tell from
  the answers which guess was right. Whoever can reach the port can keep you out that way
  while guessing, which is one more reason to keep it private.
- Compose publishes it on the host's `127.0.0.1` only. Docker Engine before 28.0.0 lets
  hosts on the same L2 segment reach ports published to localhost, and 28.2.0 to 28.3.2
  does after a firewalld reload (CVE-2025-54388); use 28.3.3 or later. The password still
  applies.
- It speaks plain HTTP. Through an SSH tunnel or a TLS reverse proxy the password is
  encrypted on the way; on a public address it is not. Ports Docker publishes also bypass
  UFW and firewalld, so `NETMORE_WEB_ADDR=0.0.0.0:9180` would put it on the internet
  whatever the host firewall says.
- Only `GET` and `HEAD` are answered (405 otherwise), so nothing can be changed through
  it. Paths and filters are checked against fixed forms and never echoed back.
- Header, read and write timeouts (5, 10 and 60 seconds), at most 16 KiB of headers, and
  at most two requests reading the store at a time.

**Stored text.**

- Pages are rendered on the server by Go's `html/template`, which escapes each value for
  where it lands (text, attribute, URL). The package never uses the types that turn that
  escaping off; a test checks.
- Pages carry no JavaScript, inline styles or event handlers, and are served under
  `Content-Security-Policy: default-src 'none'; style-src 'self'; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'`. If escaping ever failed, the browser would
  still run no script, load nothing from elsewhere and submit no form. Filters are plain
  links.
- Control characters and bidirectional overrides are replaced with `?` across the whole
  page, as in the terminal.
- Links are made only from stored sources that parse as addresses and from event IDs of
  NetMore's own form, and never leave the site.
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy:
  no-referrer`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy:
  same-origin`, and `Cache-Control: no-store`, since pages show who logged in from where.
- Tests put hostile text into every field a page shows and check that the pages hold only
  the elements and attributes the templates use, links that stay on the site, and no
  control characters; and that breaking the escaping, the cleaning, the headers or the
  password check fails them.

**The container.**

- A static Go binary that uses only the standard library and NetMore's event packages,
  in an image that holds nothing else: no shell, libraries or package manager. It is not
  position-independent, since that would need the dynamic loader, and links no C code.
- It runs as UID 65532 in group 0, which gives it read access to the store the netmore
  container writes as root, and nothing more: no capabilities, `no-new-privileges`, a
  read-only root file system and data volume, a bridge network instead of the host's,
  256 MB of memory, 64 processes and one CPU. It makes no outbound connections, though
  nothing in the container stops a compromised process from making them.
- It gets `netmore-web.env`, which holds its password only; `netmore.env`, with notifier
  and CrowdSec tokens, stays with the netmore container.

## Build and CI

- NetMore's binary is position-independent (`-buildmode=pie`), so ASLR also moves its own
  code; `netmore-web` is static (see [Web frontend](#web-frontend)). Both are built with
  `-trimpath` and stripped.
- NetMore has three direct Go dependencies; adding one needs a maintainer's approval.
- CI (`.github/workflows/ci.yml`) has `contents: read` permission only, pins every action
  to a commit, and checks out without persisted credentials. It runs `go vet`,
  `go test -race`, gofmt, shellcheck, govulncheck, each fuzz target for 30 seconds, the
  install and upgrade script tests, the Docker builds of both images, and an end-to-end
  install and upgrade on systemd. That run also checks that the running service cannot
  read `/etc/shadow` and that the upgrade state directory belongs to root alone.

## What NetMore does not protect against

- **Forged sources.** Raw-packet probes can carry any source address. A scan alert or
  report can name an innocent address: idle scans appear to come from the zombie host and
  decoys are grouped. Such scans are banned only with `ban.require_handshake: false`; then
  put the addresses you cannot afford to block (monitoring, upstream routers, your office)
  in `allowlist`.
- **Forged syslog lines.** `auth.log` and `secure` hold whatever any local user sends to
  syslog as `sshd`. On hosts with untrusted local users, brute-force bans from those files
  can be forged; read the journal (`ssh.source: journald`) instead.
- **Disk use under a flood.** Each report is a few KB in `events.jsonl`. logrotate's
  `maxsize 100M` applies only when logrotate runs (daily), so a long flood of forged
  scanners can fill the file system that holds `/var/lib/netmore` in between. A separate
  file system or a quota for it contains that.
- **A compromised process as root.** With `CAP_DAC_READ_SEARCH` it can read every file it
  is not hidden from, SSH host keys included (`netmore doctor` runs `sshd -T`, which reads
  them), and with `CAP_NET_ADMIN` change firewall rules. Run unprivileged where you can.
- **logrotate as root.** In unprivileged mode logrotate rotates files in directories the
  `netmore` user owns. logrotate refuses to rotate symlinks, but it has no `su` directive
  for NetMore's files, because the user exists only in that mode.
- **Plain-text notifiers.** `http://` targets send their tokens unencrypted. Use `https://`
  outside a trusted network.
- **Encrypted traffic.** Payload-based detection (service probes, NSE, banners) needs
  plaintext; TLS and SSH hide later traffic. Scan technique detection does not depend on
  payloads.

## Checklist for operators

1. Run unprivileged (`sudo make install-unprivileged`, `fail2ban.mode: log`) unless you
   need fail2ban's client mode.
2. Keep secrets in `/etc/netmore/netmore.env`, mode 0600, and use `https://` notifiers.
3. Put your own, monitoring and upstream addresses in `allowlist`.
4. Before enabling `netmore-upgrade.timer`, keep the checkout owned by root or an admin,
   and set `netmore.verifySignatures` if you sign your commits.
5. Prefer `ssh.source: journald` on hosts with untrusted local users.
6. Run `sudo netmore doctor` after changing the configuration or the software around
   NetMore.
7. If you run the web frontend, keep it on `127.0.0.1` and reach it through an SSH tunnel
   or a TLS reverse proxy, with a generated password in `netmore-web.env` (mode 0600).
