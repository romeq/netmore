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
set -eu

: "${DESTDIR=}" "${BINDIR:=/usr/local/bin}" "${SYSCONFDIR:=/etc}"
: "${SYSUSERSDIR:=/usr/local/lib/sysusers.d}"
config=$SYSCONFDIR/netmore/netmore.yaml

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
*)
	echo "usage: host.sh reload|relink|add-user|stop|doctor|check-fail2ban" >&2
	exit 2
	;;
esac
