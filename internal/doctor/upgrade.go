package doctor

import (
	"context"
	"strings"
	"time"
)

// upgradeState is where netmore-upgrade (contrib/install/upgrade.sh) records
// an upgrade that failed and was rolled back; it is removed on success.
const upgradeState = "/var/lib/netmore/upgrade.state"

func (d *doctor) checkUpgrade(context.Context) {
	st := map[string]string{}
	for _, l := range strings.Split(d.env.read(upgradeState), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			st[k] = v
		}
	}
	commit := st["failed"]
	if commit == "" {
		return
	}
	if len(commit) > 12 {
		commit = commit[:12]
	}
	when := st["time"]
	if t, err := time.Parse(time.RFC3339, when); err == nil {
		when = t.Local().Format("2006-01-02 15:04")
	}
	retry := st["retry"]
	if retry == "" {
		retry = "sudo netmore-upgrade"
	}
	d.warn("upgrade.failed", "The upgrade to "+commit+" failed on "+when+": "+st["reason"]+". NetMore stayed on the version it had, and unattended upgrades skip "+commit+" until a newer commit appears.",
		"See what went wrong with: journalctl -u netmore-upgrade (or the output of make upgrade).\nOnce it is fixed, retry with: "+retry)
}
