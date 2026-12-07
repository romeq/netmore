#!/bin/sh
# Install steps that act on the running system instead of on files. They do
# nothing while staging into $DESTDIR, and the systemd ones nothing on a host
# not running systemd.
#
#   host.sh reload          reload systemd's unit files
#   host.sh relink          re-enable netmore if its enable link points at a
#                           unit file that is gone (older versions installed
#                           the unit in /etc)
#   host.sh add-user        create the netmore user and let it read the config
#   host.sh stop            stop and disable netmore and its upgrade timer
#   host.sh doctor          run netmore doctor
#   host.sh check-fail2ban  check that fail2ban's configuration still loads
#   host.sh web-setup       create the netmore-readers group, let it read the
#                           event store, and generate the frontend's password
#   host.sh web-start       enable the frontend's socket, restart a running
#                           frontend, and say how to reach it
#   host.sh web-stop        stop and disable the frontend
#   host.sh web-unacl       take the netmore-readers group's access to the
#                           event store away again
set -eu

: "${DESTDIR=}" "${BINDIR:=/usr/local/bin}" "${SYSCONFDIR:=/etc}"
: "${SYSUSERSDIR:=/usr/local/lib/sysusers.d}" "${TMPFILESDIR:=/usr/local/lib/tmpfiles.d}"
config=$SYSCONFDIR/netmore/netmore.yaml
store=/var/lib/netmore
webpw=$SYSCONFDIR/netmore/web-password

say() { printf 'netmore install: %s\n' "$*" >&2; }
systemd() { [ -d /run/systemd/system ]; }

[ -z "$DESTDIR" ] || exit 0

case ${1:-} in
reload)
	systemd || exit 0
	systemctl daemon-reload
	;;
relink)
	link=$SYSCONFDIR/systemd/system/multi-user.target.wants/netmore.service
	if systemd && [ -L "$link" ] && [ ! -e "$link" ]; then
		systemctl reenable netmore
	fi
	;;
add-user)
	systemd || exit 0
	systemd-sysusers "$SYSUSERSDIR/netmore.conf"
	chgrp netmore "$SYSCONFDIR/netmore" "$config"
	systemd-tmpfiles --create "$SYSCONFDIR/tmpfiles.d/netmore.conf"
	case $(stat -c %a "$config") in
	?[4-7]?) ;;
	*) say "$config is not group-readable; the netmore user cannot read it (chmod g+r)" ;;
	esac
	;;
stop)
	systemd || exit 0
	systemctl disable --now netmore 2>/dev/null || true
	systemctl disable --now netmore-upgrade.timer 2>/dev/null || true
	;;
doctor)
	[ -x "$BINDIR/netmore" ] && [ -r "$config" ] || exit 0
	echo "Checking how NetMore fits with the software on this host (netmore doctor):"
	"$BINDIR/netmore" doctor -c "$config" || true
	;;
check-fail2ban)
	command -v fail2ban-client >/dev/null || exit 0
	if fail2ban-client -t >/dev/null 2>&1; then
		echo "fail2ban configuration OK; reload it: sudo fail2ban-client reload"
	else
		say "fail2ban's configuration no longer loads:"
		fail2ban-client -t >&2 || true
	fi
	;;
web-setup)
	systemd || {
		say "netmore-web is installed, but its units need systemd: run it yourself (netmore-web -h)"
		exit 0
	}
	systemd-sysusers "$SYSUSERSDIR/netmore-web.conf"
	# make install creates the store's directory; install-web may come first.
	[ -d "$store" ] || install -d -m 0750 "$store"
	if ! systemd-tmpfiles --create "$TMPFILESDIR/netmore-web.conf"; then
		say "could not let netmore-readers read $store: the frontend will not see events."
		say "Its file system needs POSIX ACLs (ZFS: zfs set acltype=posixacl); netmore doctor checks."
	fi
	if [ ! -e "$webpw" ]; then
		install -d -m 0750 "$SYSCONFDIR/netmore"
		(
			umask 077
			head -c 24 /dev/urandom | base64 >"$webpw.tmp"
			mv "$webpw.tmp" "$webpw"
		)
		say "generated the frontend's password in $webpw"
	fi
	;;
web-start)
	systemd || exit 0
	systemctl enable --now netmore-web.socket
	# A running frontend switches to the binary just installed.
	systemctl try-restart netmore-web.service
	listen=$(systemctl show -p Listen --value netmore-web.socket | sed 's/ (Stream)//')
	echo "netmore-web listens on ${listen:-127.0.0.1:9180} (any user name, the password from: sudo cat $webpw)."
	echo "From your own machine: ssh -N -L 9180:127.0.0.1:9180 $(hostname), then open http://127.0.0.1:9180"
	;;
web-stop)
	systemd || exit 0
	systemctl disable --now netmore-web.socket 2>/dev/null || true
	systemctl stop netmore-web.service 2>/dev/null || true
	;;
web-unacl)
	getent group netmore-readers >/dev/null || exit 0
	[ -d "$store" ] || exit 0
	if command -v setfacl >/dev/null; then
		setfacl -x d:g:netmore-readers "$store" 2>/dev/null || true
		setfacl -R -x g:netmore-readers "$store" 2>/dev/null || true
	else
		say "the netmore-readers group can still read $store; to undo that (package acl):"
		say "  sudo setfacl -x d:g:netmore-readers $store && sudo setfacl -R -x g:netmore-readers $store"
	fi
	;;
*)
	echo "usage: host.sh reload|relink|add-user|stop|doctor|check-fail2ban|web-setup|web-start|web-stop|web-unacl" >&2
	exit 2
	;;
esac
