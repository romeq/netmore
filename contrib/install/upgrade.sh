#!/bin/sh
# Upgrade, or revert, a NetMore install made from a git checkout.
#
#   netmore-upgrade              follow the checked-out branch to the newest
#                                commit of its upstream; a pinned checkout
#                                (one not on a branch) stays where it is
#   netmore-upgrade BRANCH       follow BRANCH from now on
#   netmore-upgrade COMMIT|TAG   install that version and pin the checkout
#                                there, until a BRANCH is given again
#
# `make upgrade [TO=REF]` runs this from the checkout. `make install` also
# installs it as $BINDIR/netmore-upgrade with the checkout and the install
# layout filled in below: the timer runs that copy, and so can you when the
# checkout is pinned to a commit older than `make upgrade`.
#
# A new version is built, its own check-config must accept the installed
# configuration, and its own `make install` installs it. When the service
# does not come back up, the previous version is put back. A failure is
# recorded in $NETMORE_STATEDIR/upgrade.state: `netmore doctor` reports it,
# and runs without REF skip that commit until a newer one appears.
#
# With `git config netmore.verifySignatures true` in the checkout, only a
# commit that `git verify-commit` accepts (run as the checkout's owner, with
# that user's keys and gpg.ssh.allowedSignersFile) is installed; any other
# is recorded as a failure.
#
# Exit status: 0 upgraded, already up to date, pinned, or skipped a commit
# that failed before; 1 the upgrade failed; 2 refused (usage, local changes).
#
# For tests: NETMORE_CHECKOUT and NETMORE_LAYOUT replace the two settings
# below; NETMORE_STATEDIR (/var/lib/netmore-upgrade), NETMORE_UPGRADE_SYSTEMD (1 or
# 0; default: whether systemd is running), NETMORE_UPGRADE_SETTLE (seconds
# the restarted service must stay up, 10) and NETMORE_UPGRADE_MIN (the
# oldest commit that may be installed).
set -euf

# Filled in by make install: the checkout, and the make variables of the
# install layout (PREFIX=… BINDIR=… …).
checkout=
layout=

# The checkout, and this file with it, changes while this runs: run from a
# copy.
if [ -z "${NETMORE_UPGRADE_COPY:-}" ]; then
	copy=$(mktemp "${TMPDIR:-/tmp}/netmore-upgrade.XXXXXX")
	cat "$0" >"$copy"
	NETMORE_UPGRADE_COPY=$copy exec sh "$copy" "$@"
fi
copy=$NETMORE_UPGRADE_COPY
unset NETMORE_UPGRADE_COPY
trap 'rm -f "$copy"' EXIT

say() { printf 'netmore upgrade: %s\n' "$*" >&2; }
die() {
	say "$*"
	exit 2
}
usage() {
	sed -n '2,13s/^# \{0,1\}//p' "$copy" >&2
	exit 2
}

case ${1:-} in -*) usage ;; esac
[ $# -le 1 ] || usage
ref=${1:-}

checkout=${NETMORE_CHECKOUT:-$checkout}
layout=${NETMORE_LAYOUT:-$layout}
# Not /var/lib/netmore: the netmore user owns that when the service runs
# unprivileged, and could point a file root writes there at /etc/shadow.
statedir=${NETMORE_STATEDIR:-/var/lib/netmore-upgrade}
# Where earlier versions kept them; removed after an upgrade.
legacy=
[ -n "${NETMORE_STATEDIR:-}" ] || legacy=/var/lib/netmore
settle=${NETMORE_UPGRADE_SETTLE:-10}
# The first version whose make install keeps locally changed files.
min=${NETMORE_UPGRADE_MIN:-5c94c599a7b0cd5538bda7f5b0a8b0034b67fd11}
state=$statedir/upgrade.state

[ -z "${DESTDIR:-}" ] || die "upgrades act on this system; DESTDIR is not supported"
# Settings of an outer `make upgrade` reach the inner makes through
# $layout only, the same way they do for the installed netmore-upgrade.
unset MAKEFLAGS MAKELEVEL MFLAGS
[ -n "$checkout" ] || die "no checkout: run make upgrade in it, or set NETMORE_CHECKOUT"
cd "$checkout" 2>/dev/null || die "$checkout: no such directory"
checkout=$(pwd -P)
[ -e .git ] || die "$checkout is not a git checkout"

prefix=/usr/local bindir='' datadir='' sysconfdir=/etc
for kv in $layout; do
	case $kv in
	PREFIX=*) prefix=${kv#*=} ;;
	BINDIR=*) bindir=${kv#*=} ;;
	DATADIR=*) datadir=${kv#*=} ;;
	SYSCONFDIR=*) sysconfdir=${kv#*=} ;;
	esac
done
: "${bindir:=$prefix/bin}" "${datadir:=$prefix/share/netmore}"
config=$sysconfdir/netmore/netmore.yaml
envfile=$sysconfdir/netmore/netmore.env
installed_file=$datadir/installed-commit
# Written by make install-web alone: a netmore-web binary in $bindir does
# not mean the frontend was installed, and upgrades never install it.
web_mark=$datadir/web-installed

[ -w "$bindir" ] || die "cannot write to $bindir: run it with sudo"

# Go from the official tarball is often missing from root's PATH.
command -v go >/dev/null || PATH=$PATH:/usr/local/go/bin

systemd() {
	case ${NETMORE_UPGRADE_SYSTEMD:-} in 1) return 0 ;; 0) return 1 ;; esac
	[ -d /run/systemd/system ]
}

# git runs as the checkout's owner, so root never leaves files in someone's
# .git and fetches use the owner's SSH keys. The read-only git commands make
# runs as root (describe, the install's history lookups) may use the
# checkout without git's ownership check, and write nothing (no index
# refresh by git status).
owner=$(stat -c %U . 2>/dev/null || stat -f %Su .)
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$checkout" GIT_OPTIONAL_LOCKS=0
g() {
	if [ "$(id -u)" -eq 0 ] && [ "$owner" != root ] && command -v runuser >/dev/null; then
		home=$(getent passwd "$owner" | cut -d: -f6)
		runuser -u "$owner" -- env HOME="${home:-/}" git "$@"
	else
		git "$@"
	fi
}
short() { printf '%.12s' "$1"; }
# desc COMMIT: "4268d13 (fix(doctor): judge …)", or the short hash of a
# commit this checkout does not have.
desc() {
	if g cat-file -e "$1^{commit}" 2>/dev/null; then
		printf '%s (%s)' "$(g describe --tags --always "$1")" "$(g log -1 --format=%s "$1")"
	else
		short "$1"
	fi
}
state_get() { sed -n "s/^$1=//p" "$state" 2>/dev/null | tail -n 1; }
has_target() { grep -q "^$1:" Makefile; }

# Root writes the state and opens the lock without guarding against
# symlinks, so nobody else may write to the directory.
[ -d "$statedir" ] || install -d -m 0755 "$statedir"
mode=$(stat -c %a "$statedir" 2>/dev/null || stat -f %Lp "$statedir")
uid=$(stat -c %u "$statedir" 2>/dev/null || stat -f %u "$statedir")
case $mode in *[2367]? | *[2367]) uid=writable ;; esac
if [ -L "$statedir" ] || [ "$uid" != "$(id -u)" ]; then
	die "$statedir must be a directory that only $(id -un) can write to"
fi

# One upgrade at a time.
if command -v flock >/dev/null; then
	exec 9>"$statedir/upgrade.lock"
	flock -n 9 || die "another upgrade is running"
fi

[ -z "$(g status --porcelain --untracked-files=no)" ] ||
	die "files in $checkout have local changes; commit or stash them first:
$(g status --short --untracked-files=no)"

if [ -n "$(g remote)" ]; then
	g fetch --quiet --tags || {
		say "git fetch failed"
		exit 1
	}
fi

old=$(g rev-parse HEAD)
branch=$(g symbolic-ref --quiet --short HEAD || true)
installed=$(cat "$installed_file" 2>/dev/null || true)

# follow: the branch the checkout is on afterwards; empty when pinned.
follow='' target=''
if [ -n "$ref" ]; then
	if g show-ref --verify --quiet "refs/heads/$ref" || g show-ref --verify --quiet "refs/remotes/origin/$ref"; then
		follow=$ref
	else
		target=$(g rev-parse --verify --quiet "$ref^{commit}") || die "$ref: no such branch, tag or commit"
	fi
else
	follow=$branch
	[ -n "$branch" ] || target=$old
fi
if [ -n "$follow" ]; then
	upstream=origin/$follow
	if g show-ref --verify --quiet "refs/heads/$follow"; then
		upstream=$(g rev-parse --abbrev-ref --symbolic-full-name "$follow@{upstream}" 2>/dev/null) || upstream=$follow
		g merge-base --is-ancestor "refs/heads/$follow" "$upstream" ||
			die "$follow has commits that $upstream does not; push or drop them first"
	fi
	target=$(g rev-parse "$upstream^{commit}")
fi

if g cat-file -e "$min^{commit}" 2>/dev/null && ! g merge-base --is-ancestor "$min" "$target"; then
	die "$(short "$target") predates $(short "$min"), the first version whose make install keeps your changes; it cannot be installed this way"
fi

if [ -z "$ref" ] && [ "$target" = "$(state_get failed)" ]; then
	say "skipping $(short "$target"), which failed on $(state_get time): $(state_get reason)"
	say "retry it with: $(state_get retry)"
	exit 0
fi

if [ "$target" = "$installed" ] && [ "$target" = "$old" ] && [ "$follow" = "$branch" ]; then
	if [ -n "$branch" ]; then
		say "up to date: $(desc "$target") on $branch"
	else
		say "pinned at $(desc "$target"); follow a branch again with: sudo netmore-upgrade main"
	fi
	exit 0
fi

# Moves the checkout to $target, on $follow or detached (pinned).
move() {
	if [ -n "$follow" ]; then
		[ "$follow" = "$(g symbolic-ref --quiet --short HEAD || true)" ] || g checkout --quiet "$follow"
		g merge --quiet --ff-only "$target"
	else
		g checkout --quiet --detach "$target"
	fi
}
# Puts the checkout back where it was.
back() {
	if [ -n "$branch" ]; then
		g checkout --quiet "$branch"
		g reset --quiet --keep "$old"
	else
		g checkout --quiet --detach "$old"
	fi
}

# Runs a command with the variables of netmore.env, as the service gets them
# (KEY=VALUE lines, optionally quoted; the file is not run as a script).
with_env() (
	if [ -r "$envfile" ]; then
		while IFS= read -r line || [ -n "$line" ]; do
			line=${line#"${line%%[![:space:]]*}"}
			case $line in '' | '#'* | ';'* | [!A-Za-z_]*) continue ;; *=*) ;; *) continue ;; esac
			key=${line%%=*} val=${line#*=}
			key=${key%"${key##*[![:space:]]}"}
			val=${val#"${val%%[![:space:]]*}"}
			case $key in *[!A-Za-z0-9_]*) continue ;; esac
			case $val in
			\"*\") val=${val#\"} val=${val%\"} ;;
			\'*\') val=${val#\'} val=${val%\'} ;;
			esac
			export "$key=$val"
		done <"$envfile"
	fi
	exec "$@"
)

# make in the checkout as it is now, with the recorded layout.
mk() {
	# shellcheck disable=SC2086 # layout is a list of VAR=value words
	make --no-print-directory DESTDIR= $layout VERSION="$(g describe --tags --always)" "$@"
}
# The install targets this host uses that the checked-out Makefile has.
targets() {
	t=install
	if [ -e "$sysconfdir/fail2ban/jail.d/netmore.conf" ] || [ -e "$sysconfdir/fail2ban/jail.d/netmore.local" ]; then
		has_target install-fail2ban && t="$t install-fail2ban"
	fi
	if [ -e "$sysconfdir/systemd/system/netmore.service.d/unprivileged.conf" ]; then
		has_target install-unprivileged && t="$t install-unprivileged"
	fi
	if [ -e "$web_mark" ]; then
		has_target install-web && t="$t install-web"
	fi
	echo "$t"
}
# Installs the checked-out version; DOCTOR= skips the install's own doctor
# run, which already happened, and WEB_START= leaves the frontend's socket
# as the admin left it (restart_web restarts a running frontend).
install_checkout() {
	# shellcheck disable=SC2046
	mk $(targets) DOCTOR= WEB_START= && mkdir -p "$datadir" && g rev-parse HEAD >"$installed_file"
}
# A running frontend switches to the version just installed. It only shows
# the events, so a frontend that fails is reported, not rolled back.
restart_web() {
	[ -e "$web_mark" ] && systemd || return 0
	systemctl try-restart netmore-web.service ||
		say "netmore-web did not restart: see journalctl -u netmore-web"
}

record() {
	printf 'failed=%s\nreason=%s\ntime=%s\nretry=sudo netmore-upgrade %s\n' \
		"$target" "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${follow:-$target}" >"$state"
}
# A failure before anything was installed.
abandon() {
	say "$1; nothing was installed"
	back
	record "$1"
	exit 1
}
# A failure after the new version was installed: reinstall the old one.
rollback() {
	say "$1; going back to $(desc "$old")"
	if systemd && command -v journalctl >/dev/null; then
		journalctl -u netmore -n 20 --no-pager >&2 || true
	fi
	back
	if mk build && install_checkout; then
		if [ -n "$active" ] && ! systemctl restart netmore; then
			say "the previous version does not start either: see journalctl -u netmore"
		fi
		restart_web
	else
		say "reinstalling $(short "$old") failed too: run sudo make install in $checkout"
	fi
	record "$1"
	exit 1
}

f2b_files="$sysconfdir/fail2ban/filter.d/netmore.conf $sysconfdir/fail2ban/action.d/netmore-iptables-raw.conf $sysconfdir/fail2ban/jail.d/netmore.conf"
f2b_sums() { for f in $f2b_files; do cksum "$f" 2>/dev/null || true; done; }

# Already installed: only the checkout moves (to a branch, or pinned).
if [ "$target" = "$installed" ]; then
	move
	if [ -n "$follow" ]; then
		say "$(desc "$target") is installed; following $follow"
	else
		say "pinned at $(desc "$target"), which is installed; upgrades leave it there until you run: sudo netmore-upgrade ${branch:-main}"
	fi
	exit 0
fi

# Whoever can push to the branch otherwise decides what root runs here.
if [ "$(g config --bool netmore.verifySignatures 2>/dev/null || true)" = true ]; then
	if ! verified=$(g verify-commit "$target" 2>&1); then
		[ -z "$verified" ] || say "$verified"
		say "$(short "$target") is not installed: git verify-commit does not accept its signature (netmore.verifySignatures)"
		record "$(short "$target") has no signature git verify-commit accepts (netmore.verifySignatures)"
		exit 1
	fi
fi

say "installing $(desc "$target")${installed:+, replacing $(desc "$installed")}"
move
mk build || abandon "make build failed for $(short "$target")"
if [ -e "$config" ]; then
	with_env ./netmore check-config -c "$config" >/dev/null ||
		abandon "$(short "$target") rejects $config (netmore check-config)"
	echo "Checking how NetMore $(short "$target") fits with the software on this host (netmore doctor):"
	with_env ./netmore doctor -c "$config" || true
fi

active=
if systemd && systemctl is-active --quiet netmore; then active=1; fi
f2b_before=$(f2b_sums)
install_checkout || rollback "make install failed for $(short "$target")"

if [ "$(f2b_sums)" != "$f2b_before" ] && command -v fail2ban-client >/dev/null && fail2ban-client ping >/dev/null 2>&1; then
	if fail2ban-client -t >/dev/null 2>&1 && fail2ban-client reload netmore >/dev/null 2>&1; then
		say "reloaded fail2ban's netmore jail"
	else
		say "fail2ban's netmore jail changed but did not reload; check with: sudo fail2ban-client -t"
	fi
fi

# systemd's restart counter: a version that crashes after starting may be
# running again (Restart=on-failure) by the time it is checked.
restarts() { systemctl show -p NRestarts --value netmore 2>/dev/null || true; }
if [ -n "$active" ]; then
	systemctl restart netmore || rollback "netmore $(short "$target") did not start"
	n=$(restarts)
	sleep "$settle"
	if ! systemctl is-active --quiet netmore || [ "$(restarts)" != "$n" ]; then
		rollback "netmore $(short "$target") stopped after starting"
	fi
elif systemd; then
	say "netmore.service is not running, so it was not started"
else
	say "restart NetMore to run the new version"
fi
restart_web

rm -f "$state"
[ -z "$legacy" ] || rm -f "$legacy/upgrade.state" "$legacy/upgrade.lock" 2>/dev/null || true
if [ -n "$follow" ]; then
	say "installed $(desc "$target"), following $follow"
else
	say "installed $(desc "$target") and pinned the checkout there; upgrades leave it until you run: sudo netmore-upgrade ${branch:-main}"
fi
