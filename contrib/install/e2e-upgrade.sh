#!/bin/sh
# shellcheck disable=SC2317,SC2329 # the helpers run through check "$@"
# End-to-end test of make install, make upgrade, netmore-upgrade and the
# upgrade timer on a host running systemd, as CI runs it on GitHub's Ubuntu
# runner:
#
#   sudo env PATH="$PATH" sh contrib/install/e2e-upgrade.sh
#
# It installs NetMore system-wide from a clone in /srv/netmore owned by the
# user running sudo, starts it, then upgrades, rolls back and reverts it with
# commits it makes in a scratch origin. Do not run it on a machine you care
# about.
set -eu

die() {
	echo "$*" >&2
	exit 2
}
[ "$(id -u)" -eq 0 ] || die "run it as root"
[ -d /run/systemd/system ] || die "needs a host running systemd"
user=${SUDO_USER:-}
if [ -z "$user" ] || [ "$user" = root ]; then
	die "run it with sudo, as a normal user"
fi
src=$(cd "$(dirname "$0")/../.." && pwd)
srv=/srv/netmore
[ ! -e "$srv" ] || die "$srv exists"
work=$(mktemp -d)
chown "$user" "$work"
home=$(getent passwd "$user" | cut -d: -f6)

fail=0
step() { printf '\n=== %s\n' "$*"; }
check() { # description, condition...
	d=$1
	shift
	if "$@"; then
		echo "ok: $d"
	else
		echo "FAIL: $d" >&2
		fail=1
	fi
}
not() { ! "$@"; }
as_user() { runuser -u "$user" -- env HOME="$home" "$@"; }
ug() { as_user git -c user.name=e2e -c user.email=e2e@example.invalid -c commit.gpgsign=false "$@"; }
commit() { # message, shell command run in the scratch clone: prints the commit
	as_user sh -c "cd '$work/dev' && $2" >&2
	ug -C "$work/dev" commit -q -a -m "$1" >&2
	ug -C "$work/dev" push -q origin HEAD:main >&2
	ug -C "$work/dev" rev-parse HEAD
}
at() { [ "$(ug -C "$srv" rev-parse HEAD)" = "$1" ]; }
installed() { [ "$(cat /usr/local/share/netmore/installed-commit)" = "$1" ]; }
pid() { systemctl show -p MainPID --value netmore; }
running() { systemctl is-active --quiet netmore; }
owned() { [ -z "$(find "$srv/.git" ! -user "$user" -print -quit)" ]; }
upgrade() { # how, args...: sets rc
	rc=0
	"$@" || rc=$?
}

step "a scratch origin with the commit under test on main"
ug init -q --bare -b main "$work/origin.git"
ug -C "$src" push -q "$work/origin.git" HEAD:refs/heads/main
ug clone -q "$work/origin.git" "$work/dev"
install -d -o "$user" "$srv"
ug clone -q "$work/origin.git" "$srv"
c0=$(ug -C "$srv" rev-parse HEAD)

step "make install as root, in a checkout owned by $user"
install -d -m 0750 /etc/netmore
cat >/etc/netmore/netmore.yaml <<'EOF'
hostname: e2e
notify:
  targets: []
EOF
make -C "$srv" install
check "binary installed" test -x /usr/local/bin/netmore
check "netmore-upgrade installed" test -x /usr/local/bin/netmore-upgrade
check "installed commit recorded" installed "$c0"
check "units are valid" systemd-analyze verify /usr/local/lib/systemd/system/netmore.service \
	/usr/local/lib/systemd/system/netmore-upgrade.service /usr/local/lib/systemd/system/netmore-upgrade.timer
check "the timer is not enabled" not systemctl is-enabled --quiet netmore-upgrade.timer
check "netmore.env is readable by root only" [ "$(stat -c %a /etc/netmore/netmore.env)" = 600 ]
systemctl enable --now netmore
check "netmore is running" running
# The service's own view of the file system, through its mount namespace.
check "the service cannot read /etc/shadow" [ ! -s "/proc/$(pid)/root/etc/shadow" ]
check "the service sees the rest of /etc" [ -s "/proc/$(pid)/root/etc/passwd" ]

step "make upgrade to a new commit"
c1=$(commit "e2e: a harmless change" 'echo >>README.md')
p=$(pid)
upgrade make -C "$srv" upgrade
check "exits 0" [ "$rc" = 0 ]
check "checkout at the new commit" at "$c1"
check "new commit installed" installed "$c1"
check "service restarted" [ "$(pid)" != "$p" ]
check "service running" running
check ".git is still owned by $user" owned

step "make upgrade again: nothing to do"
p=$(pid)
upgrade make -C "$srv" upgrade
check "exits 0" [ "$rc" = 0 ]
check "service not restarted" [ "$(pid)" = "$p" ]

step "a version whose service does not start is rolled back"
bad=$(commit "e2e: a unit that cannot start" "sed -i 's|^ExecStart=.*|ExecStart=/bin/false|' contrib/systemd/netmore.service")
upgrade make -C "$srv" upgrade
# make exits 2 whenever upgrade.sh fails; upgrade-test.sh checks the script's own 1.
check "make fails" [ "$rc" = 2 ]
check "checkout back at the previous commit" at "$c1"
check "previous commit installed" installed "$c1"
check "previous unit restored" grep -q '^ExecStart=/usr/local/bin/netmore run' /usr/local/lib/systemd/system/netmore.service
check "service running again" running
check "failure recorded" grep -qx "failed=$bad" /var/lib/netmore-upgrade/upgrade.state
check "state directory is root's alone" [ "$(stat -c %U:%a /var/lib/netmore-upgrade)" = root:755 ]
check "netmore doctor reports it" sh -c 'netmore doctor -c /etc/netmore/netmore.yaml | grep -q "\[upgrade.failed\]"'
upgrade /usr/local/bin/netmore-upgrade
check "unattended run skips the failed commit" [ "$rc" = 0 ]
check "skipped: checkout stays" at "$c1"

step "a fixed version installs and clears the failure"
c2=$(commit "e2e: fix the unit" 'git checkout HEAD~1 -- contrib/systemd/netmore.service')
upgrade /usr/local/bin/netmore-upgrade
check "exits 0" [ "$rc" = 0 ]
check "fixed commit installed" installed "$c2"
check "failure cleared" test ! -e /var/lib/netmore-upgrade/upgrade.state
check "service running" running

step "revert to 4268d13, which predates make upgrade"
old=$(ug -C "$srv" rev-parse 4268d13)
upgrade /usr/local/bin/netmore-upgrade 4268d13
check "exits 0" [ "$rc" = 0 ]
check "checkout at 4268d13" at "$old"
check "checkout pinned (not on a branch)" not ug -C "$srv" symbolic-ref -q HEAD
check "4268d13 installed" installed "$old"
check "the installed binary is 4268d13" sh -c '/usr/local/bin/netmore version | grep -q 4268d13'
check "that version has no make upgrade" not grep -q '^upgrade:' "$srv/Makefile"
check "netmore-upgrade is still there" test -x /usr/local/bin/netmore-upgrade
check "service running" running
upgrade /usr/local/bin/netmore-upgrade
check "pinned: an unattended run exits 0" [ "$rc" = 0 ]
check "pinned: stays at 4268d13" at "$old"

step "follow main again"
upgrade /usr/local/bin/netmore-upgrade main
check "exits 0" [ "$rc" = 0 ]
check "on main" [ "$(ug -C "$srv" symbolic-ref --short HEAD)" = main ]
check "main's newest commit installed" installed "$c2"
check "service running" running

step "versions before 5c94c59 are refused"
upgrade /usr/local/bin/netmore-upgrade b151b58
check "exits 2" [ "$rc" = 2 ]
check "checkout untouched" at "$c2"

step "the timer's service upgrades unattended"
# The unit looks for Go where the official tarball puts it.
[ -e /usr/local/go ] || ln -s "$(go env GOROOT)" /usr/local/go
c3=$(commit "e2e: another change" 'echo >>README.md')
systemctl start netmore-upgrade.service || true
check "netmore-upgrade.service succeeded" [ "$(systemctl show -p Result --value netmore-upgrade.service)" = success ]
check "new commit installed" installed "$c3"
check "service running" running
check ".git is still owned by $user" owned
[ "$fail" = 0 ] || journalctl -u netmore-upgrade -n 60 --no-pager || true

step "make uninstall"
make -C "$srv" uninstall
check "netmore-upgrade removed" test ! -e /usr/local/bin/netmore-upgrade
check "upgrade units removed" test ! -e /usr/local/lib/systemd/system/netmore-upgrade.timer
check "installed commit removed" test ! -e /usr/local/share/netmore/installed-commit
check "configuration kept" test -e /etc/netmore/netmore.yaml

echo
[ "$fail" = 0 ] && echo "e2e-upgrade: all checks passed"
exit "$fail"
