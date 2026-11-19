#!/bin/sh
# Install configuration files the way package managers do: a file is
# replaced only if nobody changed it since NetMore installed it, otherwise
# it is kept and the new version is left in the vendor directory.
#
#   conffile.sh install SRC DEST VENDOR [LEGACY_SHA256...]
#       DEST missing             -> install SRC
#       DEST is SRC              -> nothing to do
#       DEST is VENDOR or LEGACY -> unchanged since installed: replace
#       otherwise (or a symlink) -> keep DEST, report where the new one is
#       SRC is always copied to VENDOR (the reference for the next run).
#   conffile.sh migrate OLD [LEGACY_SHA256...]
#       Remove a file older NetMore versions installed, if unchanged.
#       $MIGRATE_NOTE explains what a kept, changed file still does.
#   conffile.sh remove DEST VENDOR [LEGACY_SHA256...]
#       Remove DEST if unchanged; always remove VENDOR.
#
# Paths are absolute and already include DESTDIR. Exit status is 0 unless a
# copy fails.
set -eu

say() { printf 'netmore install: %s\n' "$*" >&2; }

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum <"$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 <"$1" | cut -d' ' -f1
	else
		openssl dgst -sha256 -r <"$1" | cut -d' ' -f1
	fi
}

# pristine FILE VENDOR [LEGACY...]: FILE is what NetMore installed.
pristine() {
	f=$1 v=$2
	shift 2
	if [ -f "$v" ] && cmp -s "$f" "$v"; then
		return 0
	fi
	[ $# -gt 0 ] || return 1
	h=$(sha256 "$f")
	for x in "$@"; do
		[ "$h" = "$x" ] && return 0
	done
	return 1
}

# put SRC DEST: replace atomically, keeping DEST's mode and owner.
put() {
	src=$1 dest=$2
	mkdir -p "$(dirname "$dest")"
	tmp="$dest.netmore-tmp.$$"
	cp "$src" "$tmp"
	if [ -e "$dest" ]; then
		mode=$(stat -c %a "$dest" 2>/dev/null || stat -f %Lp "$dest")
		owner=$(stat -c %u:%g "$dest" 2>/dev/null || stat -f %u:%g "$dest")
		chmod "$mode" "$tmp"
		chown "$owner" "$tmp" 2>/dev/null || true
	else
		chmod "${MODE:-0644}" "$tmp"
	fi
	mv -f "$tmp" "$dest"
}

vendor() {
	mkdir -p "$(dirname "$2")"
	cp "$1" "$2"
	chmod 0644 "$2"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
install)
	src=$1 dest=$2 ven=$3
	shift 3
	if [ -L "$dest" ]; then
		say "kept $dest (a symlink, managed elsewhere); the new version is $ven"
	elif [ ! -e "$dest" ]; then
		put "$src" "$dest"
	elif cmp -s "$dest" "$src"; then
		:
	elif pristine "$dest" "$ven" "$@"; then
		put "$src" "$dest"
		say "updated $dest"
	else
		say "kept $dest (changed locally); the new version is $ven — compare with: diff -u $dest $ven"
	fi
	vendor "$src" "$ven"
	;;
migrate)
	old=$1
	shift
	if [ -L "$old" ]; then
		say "kept $old (a symlink, managed elsewhere)${MIGRATE_NOTE:+: $MIGRATE_NOTE}"
	elif [ -e "$old" ]; then
		if pristine "$old" /nonexistent "$@"; then
			rm -f "$old"
			say "removed $old (installed by an older NetMore, unchanged)"
		else
			say "kept $old (changed locally)${MIGRATE_NOTE:+: $MIGRATE_NOTE}"
		fi
	fi
	;;
remove)
	dest=$1 ven=$2
	shift 2
	if [ -L "$dest" ]; then
		say "kept $dest (a symlink, managed elsewhere)"
	elif [ -e "$dest" ]; then
		if pristine "$dest" "$ven" "$@"; then
			rm -f "$dest"
		else
			say "kept $dest (changed locally)"
		fi
	fi
	rm -f "$ven"
	;;
*)
	echo "usage: conffile.sh install|migrate|remove ..." >&2
	exit 2
	;;
esac
