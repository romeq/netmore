package doctor

import "context"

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
