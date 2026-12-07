package doctor

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/ban"
	"github.com/romeq/netmore/internal/config"
	"github.com/romeq/netmore/internal/jail"
)

// Action families by what they block with.
const (
	famOther = iota
	famNotify
	famNft
	famIpt
	famUfw
	famFirewalld
)

var notifyActions = []string{"dummy", "complain", "abuseipdb", "blocklist_de", "dshield", "mynetwatchman",
	"xarf-login-attack", "apprise", "smtp.py", "nsupdate", "ipthreat", "badips"}

func actionFamily(name string) int {
	switch {
	case slices.Contains(notifyActions, name) || strings.HasPrefix(name, "sendmail") || strings.HasPrefix(name, "mail"):
		return famNotify
	case strings.HasPrefix(name, "nftables"):
		return famNft
	case strings.HasPrefix(name, "iptables") || name == "netmore-iptables-raw":
		return famIpt
	case name == "ufw":
		return famUfw
	case strings.HasPrefix(name, "firewallcmd"):
		return famFirewalld
	}
	return famOther
}

// inputOnly reports whether a blocking action only filters traffic to the
// host itself (INPUT / hook input), so forwarded traffic to containers and
// pods passes. ok is false when it cannot tell.
func inputOnly(a *jail.DumpAction) (only, ok bool) {
	switch actionFamily(a.Name) {
	case famNft:
		h := a.Params["chain_hook"]
		return h == "" || h == "input", true
	case famIpt:
		c := a.Params["chain"]
		if c == "" || strings.HasPrefix(c, "<") {
			c = "INPUT"
			if a.Name == "netmore-iptables-raw" {
				c = "PREROUTING"
			}
		}
		return c != "FORWARD" && c != "DOCKER-USER" && c != "PREROUTING", true
	case famUfw, famFirewalld:
		return true, true
	}
	return false, false
}

var reF2bTime = regexp.MustCompile(`(-?\d+(?:\.\d+)?)\s*(mo|[a-z]*)`)

// f2bDuration parses fail2ban time values ("600", "10m", "1d 2h", "-1").
func f2bDuration(v string) (time.Duration, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return 0, false
	}
	units := map[string]time.Duration{"": time.Second, "s": time.Second, "sec": time.Second, "second": time.Second, "seconds": time.Second,
		"m": time.Minute, "min": time.Minute, "minute": time.Minute, "minutes": time.Minute,
		"h": time.Hour, "hour": time.Hour, "hours": time.Hour, "d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour,
		"w": 7 * 24 * time.Hour, "week": 7 * 24 * time.Hour, "weeks": 7 * 24 * time.Hour,
		"mo": 30 * 24 * time.Hour, "y": 365 * 24 * time.Hour, "year": 365 * 24 * time.Hour, "years": 365 * 24 * time.Hour}
	var total time.Duration
	ms := reF2bTime.FindAllStringSubmatch(v, -1)
	if len(ms) == 0 {
		return 0, false
	}
	for _, m := range ms {
		n, err := strconv.ParseFloat(m[1], 64)
		u, ok := units[m[2]]
		if err != nil || !ok {
			return 0, false
		}
		total += time.Duration(n * float64(u))
	}
	return total, true
}

const f2bDir = "/etc/fail2ban"

func (d *doctor) jailFiles() []string { return iniFiles(d.env.path(f2bDir), "jail") }
func (d *doctor) f2bFiles() []string  { return iniFiles(d.env.path(f2bDir), "fail2ban") }
func (d *doctor) hostPath(p string) string {
	return strings.TrimPrefix(p, strings.TrimSuffix(d.env.Root, "/"))
}

func (d *doctor) setBy(section, key string) (iniValue, bool) {
	v, ok := iniLookup(d.jailFiles(), section, key)
	if ok {
		v.File = d.hostPath(v.File)
	}
	return v, ok
}

func (d *doctor) checkFail2ban(ctx context.Context) {
	cfg := d.cfg.Fail2ban
	enabled := cfg.Enabled
	installed := d.env.exists(f2bDir + "/jail.conf")
	if !installed && !enabled {
		return
	}
	client := cfg.Client
	if client == "" {
		client = "fail2ban-client"
	}
	if enabled {
		switch {
		case !installed && cfg.Mode == "log":
			d.warn("fail2ban.not-installed", "fail2ban is enabled in mode log, but fail2ban is not installed on this host: nothing acts on "+cfg.LogPath+".",
				"Install fail2ban and the netmore jail (`sudo make install-fail2ban`), or use the crowdsec or ban.command backend.")
		case cfg.Mode != "log" && !d.env.has(client):
			d.warn("fail2ban.client-missing", fmt.Sprintf("fail2ban.mode is %s but %s is not installed, so bans fail.", cfg.Mode, client),
				"Install fail2ban, or set fail2ban.mode: log if fail2ban runs elsewhere and reads "+cfg.LogPath+".")
		}
		if run, known := d.active("fail2ban", "fail2ban-server"); installed && known && !run {
			d.warn("fail2ban.not-running", "fail2ban is installed but not running: NetMore's ban requests are not applied.",
				"sudo systemctl enable --now fail2ban")
		}
		if cfg.Mode != "log" {
			d.checkUnprivilegedClient(ctx, cfg.Mode, cfg.LogPath)
		}
		if cfg.Mode != "log" && d.env.Systemd {
			// The unit's PrivateTmp and ProtectHome hide these trees; a
			// read-only mount does not stop connect() on a socket.
			if v, ok := iniLookup(d.f2bFiles(), "Definition", "socket"); ok {
				for _, hidden := range []struct{ prefix, by string }{{"/tmp/", "PrivateTmp"}, {"/var/tmp/", "PrivateTmp"}, {"/home/", "ProtectHome"}, {"/root/", "ProtectHome"}, {"/run/user/", "ProtectHome"}} {
					if strings.HasPrefix(v.Value, hidden.prefix) {
						d.warn("fail2ban.socket-sandbox", fmt.Sprintf("%s puts fail2ban's socket at %s, which the netmore unit cannot see (%s=yes): fail2ban-client cannot connect.", d.hostPath(v.File), v.Value, hidden.by),
							fmt.Sprintf("Move the socket back to /run/fail2ban/fail2ban.sock, or: sudo systemctl edit netmore, and add\n[Service]\n%s=no", hidden.by))
						break
					}
				}
			}
		}
	}
	if !installed || !d.env.has(client) {
		return
	}
	out, err := d.env.run(ctx, client, "-d")
	if err != nil {
		// Running unprivileged (or in a sandbox), fail2ban's configuration
		// may be unreadable; that says nothing about fail2ban itself.
		if strings.Contains(strings.ToLower(err.Error()+string(out)), "permission denied") {
			return
		}
		if enabled {
			d.warn("fail2ban.config-error", "fail2ban's configuration does not load ("+err.Error()+"); fail2ban itself may refuse to start.",
				"sudo fail2ban-client -t  shows the error; check recent changes in /etc/fail2ban.")
		}
		return
	}
	jails := jail.ParseDump(out)
	j := jails[cfg.Jail]
	if j != nil && j.Backend != "systemd" && len(j.LogPaths) == 0 {
		path := cfg.LogPath
		if v, ok := d.setBy(cfg.Jail, "logpath"); ok && len(strings.Fields(v.Value)) > 0 {
			path = strings.Fields(v.Value)[0]
		}
		d.warn("fail2ban.logfile-missing", fmt.Sprintf("The %s jail watches %s, which does not exist. fail2ban refuses to start while it is missing, and that stops all its other jails (sshd included).", cfg.Jail, path),
			fmt.Sprintf("sudo install -d -m 0750 %s && sudo touch %s\n`sudo make install-fail2ban` also installs a tmpfiles.d entry that recreates it at boot.", dirOf(path), path))
	}
	if !enabled {
		return
	}
	if j == nil {
		d.jailMissing(cfg.Jail)
		return
	}
	if cfg.Mode != "client" {
		if mr := j.Opt("maxretry"); mr != "" && mr != "1" {
			src := "its configuration"
			if v, ok := d.setBy(cfg.Jail, "maxretry"); ok {
				src = v.File
			}
			d.warn("fail2ban.maxretry", fmt.Sprintf("The %s jail needs %s ban lines before it bans (maxretry, set in %s); NetMore writes one per source, so bans from the ban log never happen.", cfg.Jail, mr, src),
				fmt.Sprintf("Set maxretry = 1 in the [%s] section of %s/jail.d/%s.local.", cfg.Jail, f2bDir, cfg.Jail))
		}
		if !slices.Contains(j.LogPaths, cfg.LogPath) && len(j.LogPaths) > 0 {
			d.warn("fail2ban.logpath", fmt.Sprintf("The %s jail reads %s, but NetMore writes bans to %s.", cfg.Jail, strings.Join(j.LogPaths, ", "), cfg.LogPath),
				"Make fail2ban.log_path and the jail's logpath the same file.")
		}
		if j.Backend == "systemd" {
			d.warn("fail2ban.backend", fmt.Sprintf("The %s jail uses backend = systemd, which reads the journal and ignores %s.", cfg.Jail, cfg.LogPath),
				fmt.Sprintf("Set backend = polling in the [%s] section of %s/jail.d/%s.local.", cfg.Jail, f2bDir, cfg.Jail))
		}
	}
	d.checkF2bActions(j)
	bt, ok := f2bDuration(j.Opt("bantime"))
	if !ok {
		return
	}
	if bt > 0 && bt < time.Hour {
		d.info("fail2ban.bantime-short", fmt.Sprintf("The %s jail bans for %s only; NetMore re-bans a source at most once an hour, so a returning scanner gets through in between.", cfg.Jail, bt),
			fmt.Sprintf("Raise bantime in %s/jail.d/%s.local, or enable bantime.increment.", f2bDir, cfg.Jail))
	}
	d.checkBanDuration(j, bt)
	d.checkPurgeAge(ctx, client, out, j, bt)
}

// checkBanDuration points out ban.duration settings fail2ban never sees: the
// jail's bantime decides how long its bans last. With fail2ban as the only
// backend, a ban.duration left at its default says nothing about what the
// admin wants, and a changed bantime is how the README says to set it.
func (d *doctor) checkBanDuration(j *jail.DumpJail, bt time.Duration) {
	def := config.Default().Ban.Duration
	want := d.cfg.Ban.Duration
	if want <= 0 {
		want = def // ban.NewManager does the same
	}
	if want == bt {
		return
	}
	var others []string
	if d.cfg.CrowdSec.Enabled {
		others = append(others, "CrowdSec")
	}
	if ban.UsesDuration(d.cfg.Ban.Command) {
		others = append(others, "ban.command")
	}
	if len(others) == 0 && want == def {
		return
	}
	bans := "for " + f2bTime(bt)
	if bt < 0 {
		bans = "for good (bantime = -1)"
	}
	if isTrue(j.Opt("bantime.increment")) {
		bans += " at first (bantime.increment bans repeat offenders longer)"
	}
	set := fmt.Sprintf("add to %s/jail.d/%s.local:\n[%s]\nbantime = %s\nthen: sudo fail2ban-client reload %s", f2bDir, j.Name, j.Name, f2bTime(want), j.Name)
	if len(others) > 0 {
		d.info("fail2ban.ban-duration", fmt.Sprintf("ban.duration (%s) applies to %s but not to fail2ban: the %s jail bans %s, so the same source is blocked for different lengths.", goDuration(want), strings.Join(others, " and "), j.Name, bans),
			fmt.Sprintf("To ban for %s in fail2ban too, %s\nOr set ban.duration to the jail's bantime.", goDuration(want), set))
		return
	}
	d.warn("fail2ban.ban-duration", fmt.Sprintf("ban.duration is %s, but it does not apply to fail2ban: the %s jail's bantime decides, and it bans %s.", goDuration(want), j.Name, bans),
		fmt.Sprintf("To ban for %s, %s\nfail2ban never reads ban.duration: remove it from netmore.yaml, or keep it equal to bantime.", goDuration(want), set))
}

var reF2bVersion = regexp.MustCompile(`(\d+)\.(\d+)`)

// checkPurgeAge warns when fail2ban forgets bans on restart because they
// outlast dbpurgeage. Up to 0.10, fail2ban restores bans from its bans table,
// which purge() empties by the time each ban began, expired or not. 0.11
// added the bips table it restores from, and purges a ban there only long
// after it expired. The version is asked only when the bantime is longer.
func (d *doctor) checkPurgeAge(ctx context.Context, client string, dump []byte, j *jail.DumpJail, bt time.Duration) {
	g := jail.DumpGlobals(dump)
	switch strings.ToLower(g["dbfile"]) {
	case "none", ":memory:": // nothing survives a restart anyway
		return
	}
	purge := 24 * time.Hour // fail2ban's default
	if v, ok := g["dbpurgeage"]; ok {
		p, ok := f2bDuration(v)
		if !ok {
			return
		}
		purge = p
	}
	if purge <= 0 || bt == 0 || (bt > 0 && bt <= purge) {
		return
	}
	out, err := d.env.run(ctx, client, "--version")
	if err != nil {
		return
	}
	m := reF2bVersion.FindStringSubmatch(string(out))
	if m == nil {
		return
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major > 0 || minor > 10 {
		return
	}
	bans, keep := "for "+f2bTime(bt), f2bTime(bt)
	if bt < 0 {
		bans, keep = "for good (bantime = -1)", "3650d"
	}
	d.warn("fail2ban.dbpurgeage", fmt.Sprintf("The %s jail bans %s, longer than fail2ban's dbpurgeage (%s). fail2ban %s.%s deletes bans older than dbpurgeage from its database, expired or not, and restores bans from there when it starts: a restart lifts them early.", j.Name, bans, f2bTime(purge), m[1], m[2]),
		fmt.Sprintf("Add to %s/fail2ban.local:\n[Definition]\ndbpurgeage = %s\nthen: sudo fail2ban-client reload (a restart would lift the bans already purged)\nfail2ban 0.11 and later keep unexpired bans whatever dbpurgeage says.", f2bDir, keep))
}

// f2bTime writes d the way fail2ban's time options take it: "1d", "365d 5h".
func f2bTime(d time.Duration) string {
	if d < 0 {
		return "-1"
	}
	var parts []string
	for _, u := range []struct {
		name string
		d    time.Duration
	}{{"d", 24 * time.Hour}, {"h", time.Hour}, {"m", time.Minute}, {"s", time.Second}} {
		if n := d / u.d; n > 0 {
			parts = append(parts, strconv.FormatInt(int64(n), 10)+u.name)
			d -= n * u.d
		}
	}
	if len(parts) == 0 {
		return "0"
	}
	return strings.Join(parts, " ")
}

// goDuration writes d as netmore.yaml takes it, without zero minutes and
// seconds: "8765h", "1h30m".
func goDuration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// checkUnprivilegedClient warns when NetMore runs as a user other than root
// while fail2ban.mode needs fail2ban's root-only socket. The account systemd
// starts the service as decides, not the doctor's own uid: `sudo make
// install-unprivileged` runs the doctor as root right after adding the
// drop-in that changes it.
func (d *doctor) checkUnprivilegedClient(ctx context.Context, mode, logPath string) {
	user, file, ok := d.serviceUser(ctx)
	switch {
	case ok && user != "root":
		where := ""
		if file != "" {
			where = " (set in " + file + ")"
		}
		fix := "Set fail2ban.mode: log, then sudo systemctl restart netmore; the netmore jail picks bans up from " + logPath + "."
		if path.Base(file) == "unprivileged.conf" {
			fix += "\nOr run NetMore as root again: sudo rm " + file + " && sudo systemctl daemon-reload && sudo systemctl restart netmore"
		}
		d.warn("fail2ban.unprivileged-client", fmt.Sprintf("The netmore service runs as user %s%s, but fail2ban.mode %s talks to fail2ban's root-only socket: every ban fails with \"Permission denied to socket\".", user, where, mode), fix)
	case !ok && d.env.UID != 0:
		d.warn("fail2ban.unprivileged-client", fmt.Sprintf("NetMore runs as uid %d but fail2ban.mode %s talks to fail2ban's root-only socket.", d.env.UID, mode),
			"Set fail2ban.mode: log; the netmore jail picks bans up from "+logPath+".")
	}
}

func dirOf(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "/"
}

func (d *doctor) jailMissing(jail string) {
	files := d.jailFiles()
	if !iniHasSection(files, jail) {
		d.warn("fail2ban.jail-missing", fmt.Sprintf("fail2ban has no %s jail, so `fail2ban-client set %s banip` fails.", jail, jail),
			"sudo make install-fail2ban && sudo fail2ban-client reload")
		return
	}
	if v, ok := d.setBy(jail, "enabled"); ok && !isTrue(v.Value) {
		where := v.File
		if v.Section == "DEFAULT" {
			where += " ([DEFAULT])"
		}
		d.warn("fail2ban.jail-missing", fmt.Sprintf("The %s jail is disabled by %s (enabled = %s), so NetMore's bans fail.", jail, where, v.Value),
			fmt.Sprintf("Set enabled = true in the [%s] section of %s, or remove that line.", jail, v.File))
		return
	}
	d.warn("fail2ban.jail-missing", fmt.Sprintf("fail2ban skips the %s jail because of an error in its configuration.", jail),
		"sudo fail2ban-client -t  and /var/log/fail2ban.log show the error.")
}

func isTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "yes", "1", "on":
		return true
	}
	return false
}

func (d *doctor) checkF2bActions(j *jail.DumpJail) {
	f := d.facts
	var blocking []*jail.DumpAction
	for _, a := range j.Actions {
		if actionFamily(a.Name) != famNotify {
			blocking = append(blocking, a)
		}
	}
	if len(blocking) == 0 {
		var names []string
		for _, a := range j.Actions {
			names = append(names, a.Name)
		}
		d.warn("fail2ban.action-nonblocking", fmt.Sprintf("The %s jail's actions (%s) only report or notify: bans block nothing.", j.Name, orNone(names)),
			fmt.Sprintf("Set banaction (or action = %%(action_)s) in the [%s] section of %s/jail.d/%s.local.", j.Name, f2bDir, j.Name))
		return
	}
	for _, a := range blocking {
		switch fam := actionFamily(a.Name); {
		case fam == famIpt && !f.iptables:
			d.warn("fail2ban.action-tool", fmt.Sprintf("The %s jail bans with %s, but iptables is not installed: every ban fails.", j.Name, a.Name),
				d.banactionFix(j.Name))
		case fam == famNft && !f.nft:
			d.warn("fail2ban.action-tool", fmt.Sprintf("The %s jail bans with %s, but nft (nftables) is not installed: every ban fails.", j.Name, a.Name),
				d.banactionFix(j.Name))
		case fam == famUfw && !f.ufwEnabled:
			d.warn("fail2ban.action-tool", fmt.Sprintf("The %s jail bans with ufw, but UFW is not enabled: its rules have no effect.", j.Name),
				"sudo ufw enable, or choose another banaction.\n"+d.banactionFix(j.Name))
		case fam == famFirewalld && !d.running("firewalld", "firewalld"):
			d.warn("fail2ban.action-tool", fmt.Sprintf("The %s jail bans with %s, but firewalld is not running: every ban fails.", j.Name, a.Name),
				"sudo systemctl enable --now firewalld, or choose another banaction.\n"+d.banactionFix(j.Name))
		}
		family := map[int]string{famIpt: "ipt", famNft: "nft"}[actionFamily(a.Name)]
		if who := f.flushers[family]; family != "" && len(who) > 0 {
			d.warn("fail2ban.firewall-flush", fmt.Sprintf("The %s jail bans with %s, but %s: bans disappear until fail2ban restarts.", j.Name, a.Name, strings.Join(who, "; ")),
				d.flushFix(j.Name, family))
		}
	}
	if f.cilium && f.kubernetes {
		d.info("fail2ban.cilium", "Cilium handles Kubernetes service and NodePort traffic in eBPF before netfilter: no fail2ban action (or any iptables/nftables rule) blocks banned sources from reaching it.",
			"Block banned sources with Cilium host policies (CiliumClusterwideNetworkPolicy with ingressDeny fromCIDRSet), or at the edge firewall.")
	}
	if len(f.forwarders) > 0 {
		all := true
		for _, a := range blocking {
			if only, ok := inputOnly(a); !ok || !only {
				all = false
			}
		}
		if all {
			d.warn("fail2ban.forward", fmt.Sprintf("%s forwards traffic to containers, but the %s jail only blocks traffic to the host itself (%s): banned sources still reach published ports and NodePorts.",
				strings.Join(f.forwarders, " and "), j.Name, blocking[0].Name), d.forwardFix(j.Name))
		}
	}
}

func orNone(v []string) string {
	if len(v) == 0 {
		return "none"
	}
	return strings.Join(v, ", ")
}

func (d *doctor) forwardFix(jail string) string {
	local := fmt.Sprintf("%s/jail.d/%s.local", f2bDir, jail)
	if d.facts.nft {
		return fmt.Sprintf("Block before routing with nftables (works next to Docker, Kubernetes, UFW and firewalld). Add to %s:\n[%s]\nchain     = f2b-%s\nprotocol  = tcp, udp\nbanaction = nftables[type=allports, chain_hook=prerouting, blocktype=drop]\nthen: sudo systemctl restart fail2ban (a reload keeps the old chain)", local, jail, jail)
	}
	fix := fmt.Sprintf("Block in the raw table before routing. Add to %s:\n[%s]\nbanaction = netmore-iptables-raw\nchain     = PREROUTING\nprotocol  = all\nthen: sudo systemctl restart fail2ban", local, jail)
	if !d.env.exists(f2bDir + "/action.d/netmore-iptables-raw.conf") {
		fix += "\n(`sudo make install-fail2ban` installs the netmore-iptables-raw action.)"
	}
	return fix
}

func (d *doctor) banactionFix(jail string) string {
	switch {
	case d.facts.firewalld:
		return fmt.Sprintf("Add to %s/jail.d/%s.local:\n[%s]\nbanaction = firewallcmd-ipset[actiontype=<allports>]", f2bDir, jail, jail)
	case d.facts.nft:
		return fmt.Sprintf("Add to %s/jail.d/%s.local:\n[%s]\nbanaction = nftables[type=allports]", f2bDir, jail, jail)
	case d.facts.iptables:
		return fmt.Sprintf("Add to %s/jail.d/%s.local:\n[%s]\nbanaction = iptables-allports", f2bDir, jail, jail)
	}
	return "Install nftables (or iptables) so fail2ban has something to ban with."
}

func (d *doctor) flushFix(jail, family string) string {
	f := d.facts
	var fixes []string
	if len(f.flushers["nft"]) > 0 {
		fixes = append(fixes, "In /etc/nftables.conf, flush only the tables it defines (e.g. `destroy table inet filter` before `table inet filter { … }`) instead of `flush ruleset`, or restart fail2ban after reloading nftables.")
	}
	if family == "ipt" {
		switch {
		case f.firewalld && f.firewalldIptables:
			fixes = append(fixes, fmt.Sprintf("Ban through firewalld instead. Add to %s/jail.d/%s.local:\n[%s]\nbanaction = firewallcmd-ipset[actiontype=<allports>]", f2bDir, jail, jail))
		case f.csf:
			fixes = append(fixes, "Let CSF ban: disable fail2ban in NetMore and set\nban:\n  command: [csf, -td, \"{ip}\", \"{seconds}\", \"netmore {kind}\"]")
		case f.shorewall:
			fixes = append(fixes, fmt.Sprintf("Add to %s/jail.d/%s.local:\n[%s]\nbanaction = shorewall", f2bDir, jail, jail))
		default:
			fixes = append(fixes, "Don't save fail2ban's f2b-* chains with the persistent rules, and restart fail2ban after restoring them.")
		}
	}
	return strings.Join(fixes, "\n")
}

func (d *doctor) running(unit, proc string) bool {
	run, known := d.active(unit, proc)
	return run || !known
}
