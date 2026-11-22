package doctor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/config"
	"github.com/romeq/netmore/internal/sshmon"
)

func (d *doctor) checkSSH(ctx context.Context) {
	d.checkSSHSources(ctx)
	if !d.cfg.SSH.Enabled {
		return
	}
	d.checkSSHD(ctx)
	if d.facts.running("tailscaled") {
		if out, err := d.env.run(ctx, "tailscale", "debug", "prefs"); err == nil && strings.Contains(strings.ReplaceAll(string(out), " ", ""), `"RunSSH":true`) {
			d.info("ssh.tailscale", "Tailscale SSH is enabled: sessions through it bypass sshd and are not monitored.",
				"`tailscale set --ssh=false` to route SSH through sshd, or rely on Tailscale's own audit logs for those sessions.")
		}
	}
	if d.facts.running("teleport") {
		d.info("ssh.teleport", "Teleport is running: sessions through Teleport's SSH service bypass sshd and are not monitored.",
			"Use Teleport's audit log for those sessions; NetMore still watches sshd.")
	}
}

// sshPlan mirrors how `netmore run` picks its SSH sources.
type sshPlan struct {
	files      []string // host paths that will be followed
	journal    bool     // journald will be followed
	journalctl string
}

func (d *doctor) sshPlan() sshPlan {
	c := d.cfg.SSH
	p := sshPlan{journalctl: c.Journalctl}
	if p.journalctl == "" {
		p.journalctl = "journalctl"
	}
	if c.Source == "journald" {
		p.journal = true
		return p
	}
	for _, f := range c.Files {
		if d.env.exists(f) || c.Source == "file" {
			p.files = append(p.files, f)
		}
	}
	if len(p.files) == 0 && c.Source == "auto" && d.env.has(p.journalctl) {
		p.journal = true
	}
	return p
}

func (d *doctor) journalPresent() bool {
	return d.env.exists("/var/log/journal") || d.env.exists("/run/log/journal")
}

// newestJournalSSH returns the time of the newest sshd journal entry.
// denied reports a permission hint from journalctl.
func (d *doctor) newestJournalSSH(ctx context.Context, journalctl string) (t time.Time, denied bool, ok bool) {
	out, err := d.env.run(ctx, journalctl, "-n", "1", "-o", "json", "--no-pager",
		"SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sshd-auth")
	s := string(out)
	if strings.Contains(s, "insufficient permissions") || strings.Contains(s, "not seeing messages from other users") {
		denied = true
	}
	if err != nil && !denied {
		return t, false, false
	}
	for _, line := range strings.Split(s, "\n") {
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var rec struct {
			Realtime string `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal([]byte(line), &rec) == nil {
			if us, err := strconv.ParseInt(rec.Realtime, 10, 64); err == nil {
				return time.UnixMicro(us), denied, true
			}
		}
	}
	return t, denied, true
}

// newestFileSSH returns the time of the newest sshd line in the last 256 KiB
// of a log file.
func (d *doctor) newestFileSSH(path string) (time.Time, bool) {
	f, err := os.Open(d.env.path(path))
	if err != nil {
		return time.Time{}, false
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 256<<10 {
		_, _ = f.Seek(-256<<10, io.SeekEnd)
	}
	var newest time.Time
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	now := d.env.Now()
	for sc.Scan() {
		if e, ok := sshmon.ParseLine(sc.Text(), now); ok && e.Time.After(newest) {
			newest = e.Time
		}
	}
	return newest, !newest.IsZero()
}

func (d *doctor) checkSSHSources(ctx context.Context) {
	if !d.cfg.SSH.Enabled {
		return
	}
	p := d.sshPlan()
	jctl := d.env.has(p.journalctl)
	sshd := d.env.InContainer || d.env.has("sshd") || d.env.exists("/etc/ssh/sshd_config")
	if len(p.files) == 0 && (!p.journal || !jctl || (d.env.InContainer && !d.journalPresent())) {
		if !sshd {
			return // no sshd on this host: nothing to monitor
		}
		var cand []string
		for _, f := range []string{"/var/log/messages", "/var/log/syslog"} {
			if _, ok := d.newestFileSSH(f); ok {
				cand = append(cand, f)
			}
		}
		fix := "Install a syslog daemon (rsyslog) or systemd-journald, or point ssh.files at the file sshd logs to."
		if len(cand) > 0 {
			fix = "sshd messages are in " + strings.Join(cand, ", ") + ": add it to ssh.files."
		} else if d.env.InContainer {
			fix = "Mount the host's /var/log (and /run/log/journal on hosts with a volatile journal) into the container."
		}
		d.warn("ssh.no-source", "SSH monitoring is enabled, but there is no auth log ("+strings.Join(d.cfg.SSH.Files, ", ")+") and no journal to read.", fix)
		return
	}
	var jTime time.Time
	var jOK, denied bool
	if jctl && (p.journal || d.journalPresent()) {
		jTime, denied, jOK = d.newestJournalSSH(ctx, p.journalctl)
	}
	if p.journal && denied {
		d.warn("ssh.journal-denied", "journalctl cannot read the system journal as this user, so SSH activity from journald is invisible.",
			"Add the user NetMore runs as to the systemd-journal group (the unprivileged drop-in does), or run NetMore as root.")
	}
	if p.journal {
		if st := d.journalStorage(); strings.EqualFold(st.Value, "none") {
			d.warn("ssh.journal-storage-none", "journald is configured with Storage=none ("+st.File+"), so there is no journal to follow.",
				"Set Storage=auto (or persistent) in "+st.File+", or let rsyslog write /var/log/auth.log and use ssh.source: file.")
		}
	}
	if len(p.files) > 0 && jOK && !denied && !jTime.IsZero() {
		// Compare with when the files were last written at all: on a quiet
		// host the last sshd line may be old while cron and sudo still log.
		var mtime time.Time
		for _, f := range p.files {
			if st, err := os.Stat(d.env.path(f)); err == nil && st.ModTime().After(mtime) {
				mtime = st.ModTime()
			}
		}
		if !mtime.IsZero() && jTime.Sub(mtime) > 15*time.Minute {
			d.warn("ssh.file-stale", fmt.Sprintf("NetMore follows %s, last written %s, but the journal has sshd messages from %s: the syslog daemon no longer writes there (removed, forwarding only, or filtering).",
				strings.Join(p.files, ", "), mtime.Format("2006-01-02 15:04"), jTime.Format("2006-01-02 15:04")),
				"Set ssh.source: journald.")
		}
	}
	d.checkCloudBastion()
}

// Google Cloud's IAP TCP forwarding connects every admin's SSH session from
// this range; one brute-force ban of an IAP address locks everyone out.
var gcpIAP = netip.MustParsePrefix("35.235.240.0/20")

func (d *doctor) checkCloudBastion() {
	if !strings.Contains(d.env.read("/sys/class/dmi/id/product_name"), "Google Compute Engine") {
		return
	}
	allow, _ := config.ParsePrefixes(d.cfg.Allowlist)
	for _, p := range allow {
		if p.Overlaps(gcpIAP) {
			return
		}
	}
	d.info("ssh.gcp-iap", "This is a Google Compute Engine VM: SSH through IAP (gcloud compute ssh --tunnel-through-iap, the console's SSH button) arrives from "+gcpIAP.String()+" for every admin, so one brute-force ban blocks them all.",
		"If you use IAP, add "+gcpIAP.String()+" to allowlist.")
}

type confValue struct{ File, Value string }

// journalStorage returns the effective Storage= of journald.conf and its
// drop-ins (later files win).
func (d *doctor) journalStorage() confValue {
	files := []string{"/etc/systemd/journald.conf"}
	for _, dir := range []string{"/usr/lib/systemd/journald.conf.d", "/etc/systemd/journald.conf.d", "/run/systemd/journald.conf.d"} {
		files = append(files, d.env.glob(dir+"/*.conf")...)
	}
	var v confValue
	for _, f := range files {
		for _, line := range strings.Split(d.env.read(f), "\n") {
			line = strings.TrimSpace(line)
			if k, val, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "Storage" {
				v = confValue{f, strings.TrimSpace(val)}
			}
		}
	}
	return v
}

// sshdConfig returns sshd's effective settings (lower-case keys): `sshd -T`
// when it works, else sshd_config and its Include files (first value wins,
// Match blocks ignored).
func (d *doctor) sshdConfig(ctx context.Context) map[string]confValue {
	m := map[string]confValue{}
	if out, err := d.env.run(ctx, "sshd", "-T"); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
				m[strings.ToLower(k)] = confValue{"sshd -T", v}
			}
		}
		if len(m) > 10 {
			return m
		}
		m = map[string]confValue{}
	}
	d.parseSSHDConfig("/etc/ssh/sshd_config", m, 0)
	return m
}

func (d *doctor) parseSSHDConfig(path string, m map[string]confValue, depth int) bool {
	if depth > 8 {
		return false
	}
	for _, raw := range strings.Split(d.env.read(path), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		key := strings.ToLower(f[0])
		if key == "match" {
			return true
		}
		if len(f) < 2 {
			continue
		}
		if key == "include" {
			for _, pat := range f[1:] {
				if !strings.HasPrefix(pat, "/") {
					pat = "/etc/ssh/" + pat
				}
				for _, inc := range d.env.glob(pat) {
					if d.parseSSHDConfig(inc, m, depth+1) {
						return true
					}
				}
			}
			continue
		}
		if _, set := m[key]; !set {
			m[key] = confValue{path, strings.Join(f[1:], " ")}
		}
	}
	return false
}

func (d *doctor) checkSSHD(ctx context.Context) {
	if !d.env.has("sshd") && !d.env.exists("/etc/ssh/sshd_config") {
		return
	}
	m := d.sshdConfig(ctx)
	if v, ok := m["loglevel"]; ok {
		switch strings.ToUpper(v.Value) {
		case "QUIET", "FATAL", "ERROR":
			d.warn("sshd.loglevel", fmt.Sprintf("sshd logs at LogLevel %s (%s): logins, failures and probes are not logged, so NetMore sees none of them.", v.Value, v.File),
				"Set LogLevel INFO (or VERBOSE, which adds key fingerprints) in /etc/ssh/sshd_config and reload sshd.")
		}
	}
	if p := d.sshPlan(); len(p.files) > 0 && !p.journal {
		if v, ok := m["syslogfacility"]; ok {
			switch strings.ToUpper(v.Value) {
			case "AUTH", "AUTHPRIV":
			default:
				d.warn("sshd.facility", fmt.Sprintf("sshd logs to syslog facility %s (%s), which syslog usually writes somewhere other than %s.", v.Value, v.File, strings.Join(p.files, ", ")),
					"Set ssh.source: journald, or add the file your syslog daemon writes "+v.Value+" to ssh.files.")
			}
		}
	}
}
