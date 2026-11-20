package doctor

import (
	"context"
	"regexp"
	"strings"
)

func (d *doctor) checkSystemd(context.Context) {
	const local = "/etc/systemd/system/netmore.service"
	if !d.env.exists(local) {
		return
	}
	for _, v := range []string{"/usr/local/lib/systemd/system/netmore.service", "/usr/lib/systemd/system/netmore.service", "/lib/systemd/system/netmore.service"} {
		if d.env.exists(v) {
			d.warn("systemd.unit-shadowed", local+" overrides the installed unit "+v+": changes NetMore ships to its unit (sandbox, watchdog, paths) do not apply.",
				"Move your changes into a drop-in (sudo systemctl edit netmore), then remove "+local+" and run sudo systemctl daemon-reload.")
			return
		}
	}
}

var reUnitUser = regexp.MustCompile(`(?m)^\s*(User|DynamicUser)\s*=`)

// serviceUser returns the account systemd starts netmore.service as ("root"
// when it sets none) and the unit file or drop-in that decides it, when one
// does. ok is false when the unit is not loaded or systemd cannot be asked;
// the doctor's own uid is then the best guess.
func (d *doctor) serviceUser(ctx context.Context) (user, file string, ok bool) {
	if !d.env.Systemd || d.env.InContainer {
		return "", "", false
	}
	out, err := d.env.run(ctx, "systemctl", "show", "--property=LoadState,User,DynamicUser,FragmentPath,DropInPaths", "netmore.service")
	if err != nil {
		return "", "", false
	}
	p := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, found := strings.Cut(strings.TrimSpace(l), "="); found {
			p[k] = v
		}
	}
	if p["LoadState"] != "loaded" {
		return "", "", false
	}
	switch user = p["User"]; {
	case user == "" && isTrue(p["DynamicUser"]):
		user = "netmore" // DynamicUser names the user after the unit
	case user == "" || user == "0":
		user = "root"
	}
	// Drop-ins apply after the unit file, in the order systemd lists them.
	for _, f := range append([]string{p["FragmentPath"]}, strings.Fields(p["DropInPaths"])...) {
		if f != "" && reUnitUser.MatchString(d.env.read(f)) {
			file = f
		}
	}
	return user, file, true
}
