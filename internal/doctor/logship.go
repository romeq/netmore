package doctor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

type shipper struct {
	name  string   // display name
	id    string   // finding id part
	units []string // systemd units
	confs []string // config globs (host paths)
	user  string   // default service user when systemd cannot tell
}

var shippers = []shipper{
	{"Filebeat", "filebeat", []string{"filebeat"}, []string{"/etc/filebeat/*.yml", "/etc/filebeat/*/*.yml"}, "root"},
	{"Elastic Agent", "elastic-agent", []string{"elastic-agent"}, []string{"/opt/Elastic/Agent/*.yml"}, "root"},
	{"Fluent Bit", "fluent-bit", []string{"fluent-bit", "td-agent-bit"}, []string{"/etc/fluent-bit/*", "/etc/fluent-bit/*/*", "/etc/td-agent-bit/*"}, "root"},
	{"Fluentd", "fluentd", []string{"fluentd", "td-agent"}, []string{"/etc/fluent/*", "/etc/fluent/*/*", "/etc/td-agent/*", "/etc/td-agent/*/*"}, "_fluentd"},
	{"Vector", "vector", []string{"vector"}, []string{"/etc/vector/*", "/etc/vector/*/*"}, "vector"},
	{"Grafana Alloy", "alloy", []string{"alloy"}, []string{"/etc/alloy/*"}, "alloy"},
	{"Promtail", "promtail", []string{"promtail"}, []string{"/etc/promtail/*"}, "promtail"},
	{"OpenTelemetry Collector", "otelcol", []string{"otelcol-contrib", "otelcol"}, []string{"/etc/otelcol-contrib/*", "/etc/otelcol/*"}, "otelcol-contrib"},
	{"Splunk Universal Forwarder", "splunk", []string{"SplunkForwarder", "splunkforwarder"}, []string{"/opt/splunkforwarder/etc/system/local/inputs.conf", "/opt/splunkforwarder/etc/apps/*/local/inputs.conf"}, "splunkfwd"},
	{"Datadog Agent", "datadog", []string{"datadog-agent"}, []string{"/etc/datadog-agent/conf.d/*/*.yaml"}, "dd-agent"},
	{"Wazuh agent", "wazuh", []string{"wazuh-agent"}, []string{"/var/ossec/etc/ossec.conf"}, "root"},
	{"CloudWatch agent", "cloudwatch", []string{"amazon-cloudwatch-agent"}, []string{"/opt/aws/amazon-cloudwatch-agent/etc/*.json", "/opt/aws/amazon-cloudwatch-agent/etc/*/*"}, "root"},
	{"Google Cloud Ops Agent", "ops-agent", []string{"google-cloud-ops-agent"}, []string{"/etc/google-cloud-ops-agent/config.yaml"}, "root"},
	{"rsyslog", "rsyslog", []string{"rsyslog"}, []string{"/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf"}, "root"},
	{"syslog-ng", "syslog-ng", []string{"syslog-ng"}, []string{"/etc/syslog-ng/syslog-ng.conf", "/etc/syslog-ng/conf.d/*"}, "root"},
}

var rePrivDrop = regexp.MustCompile(`(?i)(?:\$PrivDropToUser\s+(\S+)|privDropToUser\s*=\s*"([^"]+)")`)

func (d *doctor) checkShippers(ctx context.Context) {
	store := d.cfg.Store.Path
	if store == "" {
		return
	}
	for _, s := range shippers {
		var files []string
		for _, g := range s.confs {
			files = append(files, d.env.glob(g)...)
		}
		if len(files) == 0 {
			continue
		}
		var ref, refFile, all string
		for _, f := range files {
			c := d.env.read(f)
			all += c + "\n"
			if r := referencesPath(c, store); r != "" && ref == "" {
				ref, refFile = r, f
			}
		}
		if ref == "" {
			continue
		}
		id := d.shipperIdentity(ctx, s, all)
		if id.user == "" || id.user == "root" || id.dacReadSearch {
			continue
		}
		user := id.user
		if ok, why := d.canRead(user, id.groups, store); !ok {
			dir := filepath.Dir(store)
			d.warn("logging."+s.id+".access", fmt.Sprintf("%s reads %s (%s) but runs as %s, which cannot read it (%s).", s.name, ref, refFile, user, why),
				fmt.Sprintf("sudo setfacl -m u:%[1]s:rx %[2]s && sudo setfacl -m u:%[1]s:r %[3]s && sudo setfacl -d -m u:%[1]s:r %[2]s\n(the default ACL keeps rotated files readable; needs the acl package)", user, dir, store))
		}
	}
}

// referencesPath returns the token in a config that names path, its
// directory, or a glob matching it.
func referencesPath(conf, path string) string {
	dir := filepath.Dir(path)
	for _, tok := range strings.FieldsFunc(conf, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '"' || r == '\'' || r == ',' || r == '[' || r == ']' || r == '=' || r == '(' || r == ')' || r == '<' || r == '>'
	}) {
		tok = strings.TrimSuffix(strings.TrimPrefix(tok, "file://"), "/")
		if !strings.HasPrefix(tok, "/") {
			continue
		}
		if tok == path || tok == dir {
			return tok
		}
		if strings.ContainsAny(tok, "*?[") {
			if m, _ := filepath.Match(tok, path); m {
				return tok
			}
			// "/var/lib/netmore/**" style recursive globs.
			if strings.HasSuffix(tok, "/**") && strings.HasPrefix(path, strings.TrimSuffix(tok, "**")) {
				return tok
			}
		}
	}
	return ""
}

type identity struct {
	user          string
	groups        []string // SupplementaryGroups= of the unit
	dacReadSearch bool     // AmbientCapabilities include CAP_DAC_READ_SEARCH
}

func (d *doctor) shipperIdentity(ctx context.Context, s shipper, conf string) identity {
	if s.id == "rsyslog" {
		if m := rePrivDrop.FindStringSubmatch(conf); m != nil {
			return identity{user: m[1] + m[2]}
		}
		return identity{user: "root"}
	}
	if d.env.Systemd && !d.env.InContainer {
		for _, u := range s.units {
			out, err := d.env.run(ctx, "systemctl", "show", "-p", "User", "-p", "SupplementaryGroups", "-p", "AmbientCapabilities", "-p", "LoadState", u+".service")
			if err != nil {
				continue
			}
			vals := map[string]string{}
			for _, line := range strings.Split(string(out), "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
					vals[k] = v
				}
			}
			if vals["LoadState"] == "loaded" {
				id := identity{user: vals["User"], groups: strings.Fields(vals["SupplementaryGroups"]),
					dacReadSearch: strings.Contains(vals["AmbientCapabilities"], "cap_dac_read_search") || strings.Contains(vals["AmbientCapabilities"], "cap_dac_override")}
				if id.user == "" {
					id.user = "root"
				}
				return id
			}
		}
	}
	return identity{user: s.user}
}

type account struct {
	uid  uint32
	gids []uint32
}

// lookupUser reads Root/etc/passwd and Root/etc/group; extra are group
// names the service gets on top (SupplementaryGroups=).
func (d *doctor) lookupUser(name string, extra []string) (account, bool) {
	var a account
	found := false
	for _, line := range strings.Split(d.env.read("/etc/passwd"), "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 4 && f[0] == name {
			uid, err1 := strconv.ParseUint(f[2], 10, 32)
			gid, err2 := strconv.ParseUint(f[3], 10, 32)
			if err1 == nil && err2 == nil {
				a.uid, a.gids, found = uint32(uid), []uint32{uint32(gid)}, true
			}
			break
		}
	}
	if !found {
		return a, false
	}
	for _, line := range strings.Split(d.env.read("/etc/group"), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		for _, m := range append(strings.Split(f[3], ","), extraMember(f[0], extra, name)...) {
			if m == name {
				if gid, err := strconv.ParseUint(f[2], 10, 32); err == nil {
					a.gids = append(a.gids, uint32(gid))
				}
			}
		}
	}
	return a, true
}

// allowed applies POSIX permission (and ACL) rules for want (4 = read,
// 1 = search).
func (d *doctor) allowed(a account, path string, want uint16) bool {
	st, err := os.Stat(d.env.path(path))
	if err != nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	mode := uint16(st.Mode().Perm())
	inGroup := func(g uint32) bool {
		for _, x := range a.gids {
			if x == g {
				return true
			}
		}
		return false
	}
	if a.uid == sys.Uid {
		return (mode>>6)&want == want
	}
	if d.env.ACL != nil {
		if acl, err := d.env.ACL(d.env.path(path)); err == nil && len(acl) > 0 {
			mask := uint16(7)
			for _, e := range acl {
				if e.Tag == aclMask {
					mask = e.Perm
				}
			}
			for _, e := range acl {
				if e.Tag == aclUser && e.ID == a.uid {
					return e.Perm&mask&want == want
				}
			}
			granted := false
			matched := false
			for _, e := range acl {
				if (e.Tag == aclGroupObj && inGroup(sys.Gid)) || (e.Tag == aclGroup && inGroup(e.ID)) {
					matched = true
					if e.Perm&mask&want == want {
						granted = true
					}
				}
			}
			if matched {
				return granted
			}
			return mode&want == want
		}
	}
	if inGroup(sys.Gid) {
		return (mode>>3)&want == want
	}
	return mode&want == want
}

func extraMember(group string, extra []string, user string) []string {
	for _, g := range extra {
		if g == group {
			return []string{user}
		}
	}
	return nil
}

// canRead reports whether user (with extra groups) can read path, with a
// reason when not.
func (d *doctor) canRead(user string, extra []string, path string) (bool, string) {
	a, ok := d.lookupUser(user, extra)
	if !ok {
		return true, "" // unknown user: nothing to say
	}
	if !d.env.exists(path) {
		return true, ""
	}
	dir := filepath.Dir(path)
	if !d.allowed(a, dir, 1) {
		return false, "no access to " + dir
	}
	if !d.allowed(a, path, 4) {
		return false, "no read permission on the file"
	}
	return true, ""
}
