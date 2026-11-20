#!/bin/sh
# Install configuration files the way package managers do: a file is
# replaced or removed only if nobody changed it since NetMore installed it.
#
#   conffile.sh install SRC DEST             install SRC as DEST
#   conffile.sh remove SRC DEST [NEEDED...]  remove DEST, installed from SRC,
#                                            unless one of NEEDED exists
#   conffile.sh migrate SRC OLD [NOTE]       remove OLD, where an older NetMore
#                                            installed SRC; NOTE says what OLD
#                                            still does if it is kept
#
# A file is unchanged if it matches the copy of what was installed, kept
# under $DATADIR/dist. Installs older than those copies are recognised by
# git history instead: the file matches a version of SRC some commit had.
# A changed file, or a symlink (managed elsewhere), is kept and reported.
#
# Installed files get this layout's paths ($BINDIR, $DOCDIR, $SYSCONFDIR)
# in place of the default ones they ship with. SRC is relative to the top of
# the checkout (the current directory); DEST, OLD and NEEDED are absolute
# and get $DESTDIR prepended.
set -eu

: "${DESTDIR=}" "${DATADIR:=/usr/local/share/netmore}" "${SYSCONFDIR:=/etc}"
: "${BINDIR:=/usr/local/bin}" "${DOCDIR:=/usr/local/share/doc/netmore}"
VENDOR=$DESTDIR$DATADIR/dist

say() { printf 'netmore install: %s\n' "$*" >&2; }

# layout [FILE]: FILE (or stdin) with the default paths replaced by this layout's.
layout() {
	sed -e "s|/usr/local/bin/netmore|$BINDIR/netmore|g" \
		-e "s|/usr/local/share/doc/netmore|$DOCDIR|g" \
		-e "s|/etc/netmore|$SYSCONFDIR/netmore|g" "$@"
}

# in_history FILE SRC: FILE matches SRC as one of the commits had it.
in_history() {
	for commit in $(git rev-list HEAD -- "$2" 2>/dev/null); do
		git cat-file -e "$commit:$2" 2>/dev/null || continue
		git show "$commit:$2" | layout | cmp -s - "$1" && return 0
	done
	return 1
}

# unchanged FILE COPY SRC: FILE is still what NetMore installed.
unchanged() {
	if [ -e "$2" ]; then
		cmp -s "$1" "$2"
	else
		in_history "$1" "$3"
	fi
}

# put NEW DEST: replace DEST atomically, keeping its mode and owner.
put() {
	mkdir -p "$(dirname "$2")"
	tmp=$2.netmore-tmp.$$
	cp "$1" "$tmp"
	if [ -e "$2" ]; then
		chmod "$(stat -c %a "$2" 2>/dev/null || stat -f %Lp "$2")" "$tmp"
		chown "$(stat -c %u:%g "$2" 2>/dev/null || stat -f %u:%g "$2")" "$tmp" 2>/dev/null || true
	else
		chmod 0644 "$tmp"
	fi
	mv -f "$tmp" "$2"
}

install_file() { # SRC DEST
	src=$1 dest=$DESTDIR$2 copy=$VENDOR$2
	new=$(mktemp)
	trap 'rm -f "$new"' EXIT
	layout "$src" >"$new"
	if [ -L "$dest" ]; then
		say "kept $dest (a symlink, managed elsewhere); the new version is $copy"
	elif [ ! -e "$dest" ]; then
		put "$new" "$dest"
	elif cmp -s "$dest" "$new"; then
		: # already up to date
	elif unchanged "$dest" "$copy" "$src"; then
		put "$new" "$dest"
		say "updated $dest"
	else
		say "kept $dest (changed locally); the new version is $copy — compare with: diff -u $dest $copy"
	fi
	put "$new" "$copy"
}

remove_file() { # SRC DEST [NEEDED...]
	src=$1 dest=$DESTDIR$2 copy=$VENDOR$2
	shift 2
	for needed in "$@"; do
		if [ -e "$DESTDIR$needed" ]; then
			say "kept $dest: $DESTDIR$needed still needs it"
			return
		fi
	done
	if [ -L "$dest" ]; then
		say "kept $dest (a symlink, managed elsewhere)"
	elif [ -e "$dest" ] && ! unchanged "$dest" "$copy" "$src"; then
		say "kept $dest (changed locally)"
	else
		rm -f "$dest"
	fi
	rm -f "$copy"
	find "$VENDOR" -depth -type d -empty -delete 2>/dev/null || true
}

migrate_file() { # SRC OLD [NOTE]
	src=$1 old=$DESTDIR$2 note=${3:+: $3}
	if [ -L "$old" ]; then
		say "kept $old (a symlink, managed elsewhere)$note"
	elif [ ! -e "$old" ]; then
		: # nothing to migrate
	elif in_history "$old" "$src"; then
		rm -f "$old"
		say "removed $old (installed by an older NetMore, unchanged)"
	else
		say "kept $old (changed locally)$note"
	fi
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
install) install_file "$@" ;;
remove) remove_file "$@" ;;
migrate) migrate_file "$@" ;;
*)
	echo "usage: conffile.sh install|remove|migrate SRC DEST [...]" >&2
	exit 2
	;;
esac
