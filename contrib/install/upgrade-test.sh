#!/bin/sh
# shellcheck disable=SC2317,SC2329 # the helpers run through check "$@"
# Tests for upgrade.sh, against a fake checkout whose Makefile builds a fake
# netmore and a stub systemctl. Run by `make test`.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail=0
check() { # description, condition...
	d=$1
	shift
	"$@" || {
		echo "FAIL: $d" >&2
		sed 's/^/  | /' "$t/out" >&2
		fail=1
	}
}

unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE MAKEFLAGS MAKELEVEL MFLAGS DESTDIR
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
gitc() { git -c commit.gpgsign=false -c init.defaultBranch=main "$@"; }

root=$t/root
mkdir -p "$root/bin" "$root/etc/netmore" "$t/stub"
printf 'hostname: web1\n' >"$root/etc/netmore/netmore.yaml"

# The fake NetMore behaves as the commit it was built from says (file mode).
mkdir "$t/dev"
cd "$t/dev"
gitc init -q
gitc init -q --bare "$t/origin.git"
gitc remote add origin "$t/origin.git"
cat >fake.sh <<'EOF'
#!/bin/sh
mode=@MODE@
case $1 in
check-config)
	case $mode in
	bad-config) echo "unknown key" >&2; exit 1 ;;
	needs-env) [ "${TOKEN:-}" = x ] || { echo "TOKEN is not x" >&2; exit 1; } ;;
	esac ;;
doctor) echo "no problems found" ;;
start) [ "$mode" != no-start ] ;;
crashes) [ "$mode" = crash-loop ] ;;
esac
EOF
cat >Makefile <<'EOF'
build:
	sed "s/@MODE@/$$(cat mode)/" fake.sh >netmore && chmod +x netmore
install: build
	cp netmore $(BINDIR)/netmore
	echo "install $$(git rev-parse HEAD)" >>$(LOG)
EOF
printf 'netmore\n' >.gitignore
c() { # mode message: commit, push to main, print the commit
	printf '%s\n' "$1" >mode
	printf '%s\n' "$2" >>history
	gitc add -A
	gitc commit -q -m "$2"
	gitc push -q origin HEAD:main >/dev/null 2>&1
	gitc rev-parse HEAD
}

cat >"$t/stub/systemctl" <<EOF
#!/bin/sh
echo "\$*" >>"$t/systemctl.log"
case \$1 in
is-active) [ -e "$t/active" ] ;;
restart) if "$root/bin/netmore" start; then touch "$t/active"; else rm -f "$t/active"; exit 1; fi ;;
show) # NRestarts; a crashing version is restarted again before each look
	n=\$(cat "$t/nrestarts" 2>/dev/null || echo 0)
	echo "\$n"
	if "$root/bin/netmore" crashes; then echo \$((n + 1)) >"$t/nrestarts"; fi ;;
try-restart) [ ! -e "$t/web-fails" ] ;;
esac
EOF
printf '#!/bin/sh\n' >"$t/stub/journalctl"
chmod +x "$t/stub/systemctl" "$t/stub/journalctl"

R=$(c ok root)
A=$(c ok first-installable)
B=$(c ok two)

# The install: a clone at A, with A installed and running.
gitc clone -q "$t/origin.git" "$t/srv"
git -C "$t/srv" reset -q --hard "$A"
mkdir -p "$root/share"
echo "$A" >"$root/share/installed-commit"
touch "$t/active" "$t/install.log"

up() {
	rc=0
	: >"$t/systemctl.log"
	NETMORE_CHECKOUT=$t/srv \
		NETMORE_LAYOUT="PREFIX=$root BINDIR=$root/bin DATADIR=$root/share SYSCONFDIR=$root/etc" \
		NETMORE_STATEDIR=$root/state NETMORE_UPGRADE_SYSTEMD=1 NETMORE_UPGRADE_SETTLE=0 \
		NETMORE_UPGRADE_MIN=$A LOG=$t/install.log PATH="$t/stub:$PATH" \
		sh "$here/upgrade.sh" "$@" >"$t/out" 2>&1 || rc=$?
}
head_is() { [ "$(git -C "$t/srv" rev-parse HEAD)" = "$1" ]; }
on_branch() { [ "$(git -C "$t/srv" symbolic-ref --quiet --short HEAD || true)" = "$1" ]; }
installed_is() { [ "$(cat "$root/share/installed-commit")" = "$1" ]; }
last_install_is() { [ "$(tail -n 1 "$t/install.log")" = "install $1" ]; }
installs() { wc -l <"$t/install.log" | tr -d ' '; }
restarted() { grep -qx 'restart netmore' "$t/systemctl.log"; }
failed_is() { [ "$(sed -n 's/^failed=//p' "$root/state/upgrade.state" 2>/dev/null)" = "$1" ]; }
out_has() { grep -q "$1" "$t/out"; }
not() { ! "$@"; }

up
check "upgrade succeeds" [ "$rc" = 0 ]
check "checkout follows main to the new commit" head_is "$B"
check "still on main" on_branch main
check "new commit installed" last_install_is "$B"
check "installed commit recorded" installed_is "$B"
check "service restarted" restarted
check "no failure recorded" [ ! -e "$root/state/upgrade.state" ]

n=$(installs)
up
check "second run is up to date" [ "$rc" = 0 ]
check "up to date is reported" out_has "up to date"
check "up to date installs nothing" [ "$(installs)" = "$n" ]
check "up to date does not restart" not restarted

up "$A"
check "revert to a commit succeeds" [ "$rc" = 0 ]
check "revert detaches at the commit" head_is "$A"
check "revert pins (no branch)" on_branch ""
check "reverted commit installed" installed_is "$A"

C=$(c ok three)
n=$(installs)
up
check "pinned checkout ignores new commits" [ "$rc" = 0 ]
check "pinned is reported" out_has "pinned at"
check "pinned stays" head_is "$A"
check "pinned installs nothing" [ "$(installs)" = "$n" ]

up main
check "following main again succeeds" [ "$rc" = 0 ]
check "back on main" on_branch main
check "at main's newest commit" head_is "$C"
check "main's newest installed" installed_is "$C"

D=$(c bad-config bad-config)
n=$(installs)
up
check "rejected config fails the upgrade" [ "$rc" = 1 ]
check "rejection is reported" out_has "rejects"
check "rejected: checkout goes back" head_is "$C"
check "rejected: still on main" on_branch main
check "rejected: nothing installed" [ "$(installs)" = "$n" ]
check "rejected: installed commit unchanged" installed_is "$C"
check "rejected: failure recorded" failed_is "$D"
check "rejected: retry command recorded" grep -qx 'retry=sudo netmore-upgrade main' "$root/state/upgrade.state"

up
check "failed commit is skipped" [ "$rc" = 0 ]
check "skip is reported" out_has "skipping"
check "skipped: checkout stays" head_is "$C"

up main
check "naming the branch retries the failed commit" [ "$rc" = 1 ]
check "retry: still rejected" out_has "rejects"

E=$(c no-start no-start)
up
check "service that does not start fails the upgrade" [ "$rc" = 1 ]
check "no-start: previous version reinstalled" last_install_is "$C"
check "no-start: installed commit is the previous one" installed_is "$C"
check "no-start: checkout goes back" head_is "$C"
check "no-start: failure recorded" failed_is "$E"
check "no-start: previous version running again" [ -e "$t/active" ]

L=$(c crash-loop crash-loop)
up
check "service that keeps crashing fails the upgrade" [ "$rc" = 1 ]
check "crash-loop: reported" out_has "stopped after starting"
check "crash-loop: previous version reinstalled" installed_is "$C"
check "crash-loop: failure recorded" failed_is "$L"

rm "$t/active"
F=$(c ok four)
up
check "upgrade with the service stopped succeeds" [ "$rc" = 0 ]
check "stopped: installed" installed_is "$F"
check "stopped: not started" not restarted
check "stopped: reported" out_has "not running"
check "success clears the recorded failure" [ ! -e "$root/state/upgrade.state" ]
touch "$t/active"

echo "# mine" >>"$t/srv/fake.sh"
up
check "local changes refuse the upgrade" [ "$rc" = 2 ]
check "local changes: checkout untouched" head_is "$F"
git -C "$t/srv" checkout -q -- fake.sh

# Killed after moving the checkout, before installing.
G=$(c ok five)
git -C "$t/srv" fetch -q
git -C "$t/srv" merge -q --ff-only origin/main
up
check "interrupted upgrade is finished" [ "$rc" = 0 ]
check "interrupted: installed" installed_is "$G"

H=$(c needs-env needs-env)
up
check "config needing netmore.env fails without it" [ "$rc" = 1 ]
printf '# settings\nTOKEN="x"\n' >"$root/etc/netmore/netmore.env"
up main
check "check-config sees netmore.env" [ "$rc" = 0 ]
check "needs-env: installed" installed_is "$H"

# The web frontend: installed by make install-web only, then reinstalled
# and restarted with NetMore.
cat >>Makefile <<'EOF'
install-web: build
	echo "install-web $$(git rev-parse HEAD) start=$(WEB_START)" >>$(LOG)
EOF
W=$(c ok web-target)
up
check "web target: upgrade succeeds" [ "$rc" = 0 ]
check "no netmore-web: install-web left out" not grep -q '^install-web' "$t/install.log"
check "no netmore-web: not restarted" not grep -q netmore-web "$t/systemctl.log"
# A binary that make install-web did not put there.
touch "$root/bin/netmore-web"
W=$(c ok web-binary-only)
up
check "netmore-web binary alone: upgrade succeeds" [ "$rc" = 0 ]
check "netmore-web binary alone: install-web left out" not grep -q '^install-web' "$t/install.log"
check "netmore-web binary alone: not restarted" not grep -q netmore-web "$t/systemctl.log"
touch "$root/share/web-installed"
W=$(c ok web-installed)
up
check "netmore-web: upgrade succeeds" [ "$rc" = 0 ]
check "netmore-web: install-web runs, leaving the socket alone" grep -qx "install-web $W start=" "$t/install.log"
check "netmore-web: netmore restarted" restarted
check "netmore-web: restarted last" [ "$(tail -n 1 "$t/systemctl.log")" = "try-restart netmore-web.service" ]
touch "$t/web-fails"
W=$(c ok web-fails)
up
check "a frontend that does not restart does not fail the upgrade" [ "$rc" = 0 ]
check "web fails: NetMore's new version stays" installed_is "$W"
check "web fails: reported" out_has "netmore-web did not restart"
rm -f "$t/web-fails" "$root/bin/netmore-web" "$root/share/web-installed"
H=$W

# Root writes the state through whatever is at its path.
chmod 0775 "$root/state"
up
check "group-writable state directory is refused" [ "$rc" = 2 ]
check "group-writable state: reported" out_has "only $(id -un) can write"
chmod 0755 "$root/state"
mv "$root/state" "$root/state.real"
ln -s "$root/state.real" "$root/state"
up
check "symlinked state directory is refused" [ "$rc" = 2 ]
rm "$root/state"
mv "$root/state.real" "$root/state"

# netmore.verifySignatures: only commits git verify-commit accepts.
if command -v ssh-keygen >/dev/null; then
	ssh-keygen -q -t ed25519 -N '' -C test -f "$t/signer"
	printf 'test@example.invalid namespaces="git" %s\n' "$(cat "$t/signer.pub")" >"$t/allowed"
	git -C "$t/srv" config netmore.verifySignatures true
	git -C "$t/srv" config gpg.ssh.allowedSignersFile "$t/allowed"
	U=$(c ok unsigned)
	n=$(installs)
	up
	check "unsigned commit is refused" [ "$rc" = 1 ]
	check "unsigned: reported" out_has "verify-commit does not accept"
	check "unsigned: nothing installed" [ "$(installs)" = "$n" ]
	check "unsigned: checkout stays" head_is "$H"
	check "unsigned: failure recorded" failed_is "$U"
	# signed MESSAGE KEY: a commit signed with KEY, pushed to main
	signed() {
		echo "$1" >>history
		gitc add -A
		gitc -c gpg.format=ssh -c user.signingkey="$2" commit -q -S -m "$1"
		gitc push -q origin HEAD:main >/dev/null 2>&1
		gitc rev-parse HEAD
	}
	ssh-keygen -q -t ed25519 -N '' -C other -f "$t/other"
	O=$(signed other-key "$t/other")
	up
	check "commit signed with a key not allowed is refused" [ "$rc" = 1 ]
	check "other key: nothing installed" [ "$(installs)" = "$n" ]
	check "other key: failure recorded" failed_is "$O"
	S=$(signed signed "$t/signer")
	up
	check "signed commit is installed" [ "$rc" = 0 ]
	check "signed: installed" installed_is "$S"
	check "signed: failure cleared" [ ! -e "$root/state/upgrade.state" ]
	git -C "$t/srv" config --unset netmore.verifySignatures
	H=$S
fi

up "$R"
check "commit before the minimum is refused" [ "$rc" = 2 ]
check "minimum: reported" out_has "predates"
check "minimum: checkout untouched" head_is "$H"

up no-such-ref
check "unknown ref is refused" [ "$rc" = 2 ]

up a b
check "two arguments are refused" [ "$rc" = 2 ]

rm -rf "$t/srv/.git"
up
check "not a checkout is refused" [ "$rc" = 2 ]

[ "$fail" = 0 ] && echo "upgrade.sh: all tests passed"
exit "$fail"
