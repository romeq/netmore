#!/bin/sh
# Tests for conffile.sh and host.sh. Run by `make test`.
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
		fail=1
	}
}
run() { sh "$here/conffile.sh" "$@" 2>"$t/log"; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export DESTDIR="$t/root" DATADIR=/share
root=$DESTDIR copy=$DESTDIR/share/dist

# A checkout whose history has v1 and v2 of x.conf, and old.conf, since deleted.
mkdir "$t/repo"
cd "$t/repo"
git init -q
commit() {
	git add -A
	git -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false \
		commit -q --no-verify -m "$1"
}
printf 'v1\n' >x.conf
printf 'old\n' >old.conf
commit one
printf 'v2\n' >x.conf
rm old.conf
commit two

run install x.conf /etc/x.conf
check "fresh install" grep -qx v2 "$root/etc/x.conf"
check "copy of the installed file" grep -qx v2 "$copy/etc/x.conf"
check "fresh install is quiet" test ! -s "$t/log"

printf 'v3\n' >x.conf
run install x.conf /etc/x.conf
check "unchanged file is updated" grep -qx v3 "$root/etc/x.conf"
check "update is reported" grep -q "updated $root/etc/x.conf" "$t/log"

printf 'mine\n' >"$root/etc/x.conf"
printf 'v4\n' >x.conf
run install x.conf /etc/x.conf
check "local change kept" grep -qx mine "$root/etc/x.conf"
check "copy holds the new version" grep -qx v4 "$copy/etc/x.conf"
check "kept file is reported with a diff hint" grep -q "diff -u $root/etc/x.conf $copy/etc/x.conf" "$t/log"
run install x.conf /etc/x.conf
check "local change still kept on the next run" grep -qx mine "$root/etc/x.conf"

# Installed by a version that kept no copy: git history tells.
rm "$copy/etc/x.conf"
printf 'v1\n' >"$root/etc/x.conf"
chmod 0640 "$root/etc/x.conf"
run install x.conf /etc/x.conf
check "file from an older commit is updated" grep -qx v4 "$root/etc/x.conf"
check "mode kept on update ($(mode "$root/etc/x.conf"))" test "$(mode "$root/etc/x.conf")" = 640
rm "$copy/etc/x.conf"
printf 'mine\n' >"$root/etc/x.conf"
run install x.conf /etc/x.conf
check "file no commit had is kept" grep -qx mine "$root/etc/x.conf"

printf 'ExecStart=/usr/local/bin/netmore run -c /etc/netmore/netmore.yaml\n' >unit
BINDIR=/opt/bin SYSCONFDIR=/opt/etc sh "$here/conffile.sh" install unit /lib/unit
check "paths follow the layout" grep -qx 'ExecStart=/opt/bin/netmore run -c /opt/etc/netmore/netmore.yaml' "$root/lib/unit"

# Symlinks (masked units, files from configuration management) are left alone.
ln -s /dev/null "$root/etc/masked.conf"
run install x.conf /etc/masked.conf
check "symlink kept" test -L "$root/etc/masked.conf"
check "symlink reported" grep -q symlink "$t/log"
run remove x.conf /etc/masked.conf
check "symlink not removed" test -L "$root/etc/masked.conf"

printf 'old\n' >"$root/etc/old.local"
run migrate old.conf /etc/old.local
check "unchanged file from an older version migrated away" test ! -e "$root/etc/old.local"
check "migration reported" grep -q "removed $root/etc/old.local" "$t/log"
printf 'tuned\n' >"$root/etc/old.local"
run migrate old.conf /etc/old.local "it now overrides the shipped jail"
check "changed old file kept" grep -qx tuned "$root/etc/old.local"
check "migrate note shown" grep -q "overrides the shipped jail" "$t/log"
run migrate old.conf /etc/none
check "migrate of a missing file is a no-op" test ! -e "$root/etc/none"

run install x.conf /etc/r/r1
run remove x.conf /etc/r/r1
check "unchanged file removed" test ! -e "$root/etc/r/r1"
check "copy removed" test ! -e "$copy/etc/r/r1"
check "empty copy directories removed" test ! -d "$copy/etc/r"
run install x.conf /etc/r2
printf 'mine\n' >"$root/etc/r2"
run remove x.conf /etc/r2
check "changed file kept on remove" grep -qx mine "$root/etc/r2"
check "kept file reported on remove" grep -q "kept $root/etc/r2" "$t/log"
run install x.conf /etc/r3
touch "$root/etc/user"
run remove x.conf /etc/r3 /etc/none /etc/user
check "file kept while needed" test -e "$root/etc/r3"
check "copy kept while needed" test -e "$copy/etc/r3"
check "need reported" grep -q "kept $root/etc/r3: $root/etc/user still needs it" "$t/log"

# Outside a git checkout (a release tarball) only the copies tell.
mkdir "$t/plain"
cp x.conf "$t/plain/"
cd "$t/plain"
printf 'v1\n' >"$root/etc/y.conf"
run install x.conf /etc/y.conf
check "without git history an existing file is kept" grep -qx v1 "$root/etc/y.conf"

for step in reload relink add-user stop doctor check-fail2ban web-setup web-start web-stop web-unacl; do
	check "host.sh $step does nothing while staging" sh "$here/host.sh" "$step"
done

if [ $fail -ne 0 ]; then
	exit 1
fi
echo "ok  	contrib/install"
