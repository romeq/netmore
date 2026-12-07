# Security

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

## How NetMore is hardened

NetMore runs as root, or as the `netmore` user with `CAP_NET_RAW` and `CAP_NET_ADMIN`. It
parses packets, banners and log lines that anyone on the network or the host can shape,
and it asks the host's firewall to block addresses. The wiki's
[Security](https://github.com/romeq/netmore/wiki/Security) page describes what it trusts,
how the service, the containers, the install, the upgrades, the parsers, the bans, the
notifiers and the web frontend are hardened, what NetMore does not protect against, and
a checklist for operators.
