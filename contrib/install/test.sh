#!/bin/sh
# Tests for conffile.sh. Run by `make test`.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cf="$here/conffile.sh"
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail=0
check() { # description, condition...
	d=$1
	shift
	if "$@"; then :; else
		echo "FAIL: $d" >&2
		fail=1
	fi
}
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum <"$1" | cut -d' ' -f1; else shasum -a 256 <"$1" | cut -d' ' -f1; fi; }

printf 'v1\n' >"$t/v1"
printf 'v2\n' >"$t/v2"
printf 'v3\n' >"$t/v3"
dest="$t/etc/x.conf" ven="$t/share/dist/etc/x.conf"

sh "$cf" install "$t/v1" "$dest" "$ven" 2>"$t/log"
check "fresh install" cmp -s "$dest" "$t/v1"
check "vendor copy" cmp -s "$ven" "$t/v1"
check "fresh install is quiet" test ! -s "$t/log"

sh "$cf" install "$t/v2" "$dest" "$ven" 2>"$t/log"
check "unchanged file is updated" cmp -s "$dest" "$t/v2"
check "update is reported" grep -q "updated $dest" "$t/log"

printf 'mine\n' >"$dest"
chmod 0600 "$dest"
sh "$cf" install "$t/v3" "$dest" "$ven" 2>"$t/log"
check "local change kept" grep -q mine "$dest"
check "vendor holds the new version" cmp -s "$ven" "$t/v3"
check "kept file is reported with a diff hint" grep -q "diff -u $dest $ven" "$t/log"
sh "$cf" install "$t/v3" "$dest" "$ven" 2>"$t/log"
check "local change still kept on the next run" grep -q mine "$dest"

# Installed by a version that kept no vendor copy.
rm -f "$ven"
cp "$t/v1" "$dest"
chmod 0640 "$dest"
sh "$cf" install "$t/v2" "$dest" "$ven" "0000" "$(sha "$t/v1")" 2>/dev/null
check "legacy pristine file replaced" cmp -s "$dest" "$t/v2"
m=$(stat -c %a "$dest" 2>/dev/null || stat -f %Lp "$dest")
check "mode kept on replace ($m)" test "$m" = 640

# Symlinks (masked units, files from configuration management) are left alone.
ln -sf /dev/null "$t/etc/masked.conf"
sh "$cf" install "$t/v1" "$t/etc/masked.conf" "$t/share/dist/masked" 2>"$t/log"
check "symlink kept" test -L "$t/etc/masked.conf"
check "symlink reported" grep -q "symlink" "$t/log"
sh "$cf" remove "$t/etc/masked.conf" "$t/share/dist/masked" 2>/dev/null
check "symlink not removed" test -L "$t/etc/masked.conf"

cp "$t/v1" "$t/etc/old.local"
sh "$cf" migrate "$t/etc/old.local" "$(sha "$t/v1")" 2>"$t/log"
check "pristine legacy file migrated away" test ! -e "$t/etc/old.local"
printf 'tuned\n' >"$t/etc/old.local"
MIGRATE_NOTE="it now overrides the shipped jail" sh "$cf" migrate "$t/etc/old.local" "$(sha "$t/v1")" 2>"$t/log"
check "changed legacy file kept" test -e "$t/etc/old.local"
check "migrate note shown" grep -q "overrides the shipped jail" "$t/log"
sh "$cf" migrate "$t/etc/none" "$(sha "$t/v1")"
check "migrate of a missing file is a no-op" test ! -e "$t/etc/none"

sh "$cf" install "$t/v1" "$t/etc/r1" "$t/share/dist/r1" 2>/dev/null
sh "$cf" remove "$t/etc/r1" "$t/share/dist/r1" 2>/dev/null
check "pristine file removed" test ! -e "$t/etc/r1"
check "vendor copy removed" test ! -e "$t/share/dist/r1"
sh "$cf" install "$t/v1" "$t/etc/r2" "$t/share/dist/r2" 2>/dev/null
printf 'mine\n' >"$t/etc/r2"
sh "$cf" remove "$t/etc/r2" "$t/share/dist/r2" 2>"$t/log"
check "changed file kept on remove" test -e "$t/etc/r2"
check "kept file reported on remove" grep -q "kept $t/etc/r2" "$t/log"

if [ $fail -ne 0 ]; then
	exit 1
fi
echo "ok  	contrib/install"
