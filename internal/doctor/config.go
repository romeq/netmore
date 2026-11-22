package doctor

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// The files the installed unit uses (contrib/systemd/netmore.service).
const (
	configDir  = "/etc/netmore"
	configFile = configDir + "/netmore.yaml"
	envFile    = configDir + "/netmore.env"
)

// rootUID is who must own NetMore's configuration; tests use their own uid.
var rootUID uint32

// checkConfigFiles reports configuration that others can change or read.
// It decides which commands run as root (ban.command, command notifiers,
// fail2ban.client, ssh.journalctl): in the service, and in netmore doctor
// and netmore-upgrade run by root. netmore.env, and the config unless it
// takes them from there, hold notifier tokens and ban backend passwords.
func (d *doctor) checkConfigFiles(context.Context) {
	for _, p := range []string{configDir, configFile, envFile} {
		st, sys, ok := d.stat(p)
		if !ok {
			continue
		}
		var who, fix []string
		if sys.Uid != rootUID {
			who = append(who, "its owner "+d.userName(sys.Uid))
			fix = append(fix, "sudo chown root "+p)
		}
		groupW, otherW := st.Mode()&0o020 != 0 && sys.Gid != 0, st.Mode()&0o002 != 0
		if groupW {
			who = append(who, "group "+d.groupName(sys.Gid))
		}
		if otherW {
			who = append(who, "every user")
		}
		if groupW || otherW {
			fix = append(fix, "sudo chmod go-w "+p)
		}
		if len(who) > 0 {
			d.warn("config.writable", fmt.Sprintf("%s can be changed by %s. NetMore's configuration names commands that run as root (ban.command, command notifiers, fail2ban.client, ssh.journalctl), in the service and when root runs netmore doctor or netmore-upgrade, so whoever can change it can run commands as root.", p, strings.Join(who, " and ")),
				strings.Join(fix, " && "))
		}
	}

	dst, dsys, ok := d.stat(configDir)
	if !ok {
		return
	}
	netmoreGID, hasNetmore := d.groupID("netmore")
	for _, p := range []string{envFile, configFile} {
		st, sys, ok := d.stat(p)
		if !ok {
			continue
		}
		var who, fix []string
		if st.Mode()&0o004 != 0 && dst.Mode()&0o001 != 0 {
			who = append(who, "every user")
			fix = append(fix, "sudo chmod o-r "+p)
		}
		// Members of the file's group pass the directory as its group or as
		// others. The netmore group is the unprivileged service's own.
		passes := dsys.Gid == sys.Gid && dst.Mode()&0o010 != 0 || dst.Mode()&0o001 != 0
		if st.Mode()&0o040 != 0 && sys.Gid != 0 && (!hasNetmore || sys.Gid != netmoreGID) && passes {
			who = append(who, "group "+d.groupName(sys.Gid))
			fix = append(fix, "sudo chgrp root "+p)
		}
		if len(who) == 0 {
			continue
		}
		readers := strings.Join(who, " and ")
		if p == envFile {
			d.warn("config.secrets-readable", fmt.Sprintf("%s can be read by %s. It holds the secrets NetMore's configuration refers to (notifier tokens and webhook URLs, the CrowdSec password).", p, readers),
				strings.Join(fix, " && ")+"\nsystemd reads it as root before NetMore starts; nobody else needs to.")
		} else {
			d.warn("config.secrets-readable", fmt.Sprintf("%s can be read by %s, and so can any notifier token, webhook URL or CrowdSec password written in it rather than taken from netmore.env.", p, readers),
				strings.Join(fix, " && ")+"\nWhen the service runs unprivileged, the netmore group needs to read it; nobody else does.")
		}
	}
}

func (d *doctor) stat(p string) (os.FileInfo, *syscall.Stat_t, bool) {
	st, err := os.Stat(d.env.path(p))
	if err != nil {
		return nil, nil, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return st, sys, ok
}

// userName and groupName look an id up in Root/etc/passwd or /etc/group.
func (d *doctor) userName(uid uint32) string {
	if n, ok := d.idName("/etc/passwd", uid); ok {
		return n
	}
	return "uid " + strconv.FormatUint(uint64(uid), 10)
}

func (d *doctor) groupName(gid uint32) string {
	if n, ok := d.idName("/etc/group", gid); ok {
		return n
	}
	return "gid " + strconv.FormatUint(uint64(gid), 10)
}

func (d *doctor) idName(file string, id uint32) (string, bool) {
	for _, line := range strings.Split(d.env.read(file), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 && f[2] == strconv.FormatUint(uint64(id), 10) {
			return f[0], true
		}
	}
	return "", false
}

func (d *doctor) groupID(name string) (uint32, bool) {
	for _, line := range strings.Split(d.env.read("/etc/group"), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 && f[0] == name {
			if id, err := strconv.ParseUint(f[2], 10, 32); err == nil {
				return uint32(id), true
			}
		}
	}
	return 0, false
}
