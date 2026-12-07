package doctor

import "context"

// webMarks are where `make install-web` records that it installed the web
// frontend ($(DATADIR)/web-installed), for the usual PREFIXes.
var webMarks = []string{"/usr/local/share/netmore/web-installed", "/usr/share/netmore/web-installed"}

// webStore is the directory netmore-web.service reads the event store from;
// tmpfiles.d/netmore-web.conf lets the netmore-readers group read it.
const webStore = "/var/lib/netmore"

// checkWeb warns when the web frontend is installed but the ACL that lets
// it read the event store is missing: the group was never created,
// systemd-tmpfiles did not run, or the file system has no POSIX ACLs.
func (d *doctor) checkWeb(context.Context) {
	if !d.env.Systemd || d.env.ACL == nil || !d.env.exists(webStore) {
		return // without systemd, make install-web sets nothing up
	}
	installed := false
	for _, m := range webMarks {
		installed = installed || d.env.exists(m)
	}
	if !installed {
		return
	}
	const tmpfiles = "sudo systemd-tmpfiles --create netmore-web.conf"
	gid, ok := d.groupID("netmore-readers")
	if !ok {
		d.warn("web.store-access", "The web frontend (netmore-web) runs in the netmore-readers group, which does not exist: it cannot read the event store.",
			"sudo systemd-sysusers netmore-web.conf && "+tmpfiles)
		return
	}
	acl, err := d.env.ACL(d.env.path(webStore))
	if err != nil {
		return
	}
	if aclGrants(acl, gid, 5) {
		return
	}
	d.warn("web.store-access", "The web frontend (netmore-web) cannot read the event store: "+webStore+" has no ACL entry that lets the netmore-readers group read it.",
		tmpfiles+"\nIf that fails, "+webStore+"'s file system has no POSIX ACLs (ext4, xfs and btrfs have them; ZFS: zfs set acltype=posixacl).")
}

// aclGrants reports whether acl gives group gid the permissions want
// (4 = read, 1 = search), after the mask.
func aclGrants(acl []ACLEntry, gid uint32, want uint16) bool {
	mask := uint16(7)
	for _, e := range acl {
		if e.Tag == aclMask {
			mask = e.Perm
		}
	}
	for _, e := range acl {
		if e.Tag == aclGroup && e.ID == gid && e.Perm&mask&want == want {
			return true
		}
	}
	return false
}
