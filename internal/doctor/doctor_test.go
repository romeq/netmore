package doctor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/config"
	"github.com/romeq/netmore/internal/crowdsec"
	"github.com/romeq/netmore/internal/notify"
)

var testNow = time.Date(2026, 11, 19, 12, 0, 0, 0, time.Local)

type fixture struct {
	t     *testing.T
	root  string
	cfg   *config.Config
	env   *Env
	cmds  map[string]func() ([]byte, error)
	dials map[string]error
	ran   []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, root: t.TempDir(), cfg: config.Default(), cmds: map[string]func() ([]byte, error){}, dials: map[string]error{}}
	f.cfg.Hostname = "web1"
	f.cfg.Notify.Targets = nil
	f.env = &Env{
		Root: f.root,
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			line := strings.TrimSpace(filepath.Base(name) + " " + strings.Join(args, " "))
			f.ran = append(f.ran, line)
			if c, ok := f.cmds[line]; ok {
				return c()
			}
			return []byte(name + ": command failed"), errors.New("exit status 1")
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			if err, ok := f.dials[addr]; ok {
				return nil, err
			}
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		},
		Getenv: func(string) string { return "" },
		Now:    func() time.Time { return testNow },
	}
	return f
}

func (f *fixture) file(path, content string) *fixture {
	f.t.Helper()
	p := filepath.Join(f.root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
	return f
}

func (f *fixture) exe(names ...string) *fixture {
	for _, n := range names {
		f.file("/usr/bin/"+n, "#!/bin/sh\n")
		if err := os.Chmod(filepath.Join(f.root, "/usr/bin/"+n), 0o755); err != nil {
			f.t.Fatal(err)
		}
	}
	return f
}

func (f *fixture) procs(names ...string) *fixture {
	f.file("/proc/1/comm", "systemd\n")
	for i, n := range names {
		f.file("/proc/"+string(rune('2'+i))+"0/comm", n+"\n")
	}
	return f
}

func (f *fixture) cmd(line, out string, err error) *fixture {
	f.cmds[line] = func() ([]byte, error) { return []byte(out), err }
	return f
}

func (f *fixture) testdata(name string) string {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

func (f *fixture) run() []Finding {
	return Run(context.Background(), f.cfg, f.env)
}

func ids(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func find(fs []Finding, id string) *Finding {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

func expect(t *testing.T, fs []Finding, want ...string) {
	t.Helper()
	got := ids(fs)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("findings %v, want %v", got, want)
		for _, f := range fs {
			t.Logf("  %s: %s", f.ID, f.Message)
		}
	}
}

func TestRunOnEmptyRoot(t *testing.T) {
	f := newFixture(t)
	expect(t, f.run())
	f.env.InContainer = true
	expect(t, f.run(), "env.container", "ssh.no-source")
}

func TestFormat(t *testing.T) {
	var b bytes.Buffer
	Format(&b, []Finding{{ID: "fail2ban.maxretry", Level: Warn, Area: "fail2ban", Message: "Jail needs 3.", Fix: "line one\nline two"}, {ID: "capture.uncaptured", Area: "capture", Message: "eth1"}})
	want := "WARN  fail2ban   Jail needs 3.  [fail2ban.maxretry]\n      fix: line one\n           line two\n\nINFO  capture    eth1  [capture.uncaptured]\n"
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
	b.Reset()
	Format(&b, nil)
	if b.String() != "no problems found\n" {
		t.Errorf("empty: %q", b.String())
	}
}

// fail2ban installed with the shipped jail, nftables banaction, running.
func f2bHost(t *testing.T) *fixture {
	f := newFixture(t)
	f.cfg.Fail2ban.Enabled = true
	f.file("/etc/fail2ban/jail.conf", "[DEFAULT]\nenabled = false\nmaxretry = 5\n")
	f.file("/etc/fail2ban/jail.d/netmore.conf", "[netmore]\nenabled = true\nfilter = netmore\nlogpath = /var/log/netmore/bans.log\nmaxretry = 1\n")
	f.file("/var/log/netmore/bans.log", "")
	f.exe("fail2ban-client", "nft").procs("fail2ban-server")
	f.cmd("fail2ban-client -d", f.testdata("f2b-dump-debian.txt"), nil)
	return f
}

// serviceAs installs netmore.service under systemd with the given `systemctl
// show` properties and, when dropin is set, a drop-in with that content.
func serviceAs(f *fixture, props, dropin, content string) {
	const unit = "/usr/local/lib/systemd/system/netmore.service"
	f.env.Systemd = true
	f.exe("systemctl").cmd("systemctl is-active fail2ban.service", "active\n", nil)
	f.file(unit, "[Service]\nExecStart=/usr/local/bin/netmore run\n")
	if dropin != "" {
		f.file(dropin, content)
	}
	f.cmd("systemctl show --property=LoadState,User,DynamicUser,FragmentPath,DropInPaths netmore.service",
		"LoadState=loaded\n"+props+"FragmentPath="+unit+"\nDropInPaths="+dropin+"\n", nil)
}

func netmoreOnly(dump, replace, with string) string {
	var out []string
	for _, l := range strings.Split(dump, "\n") {
		if strings.Contains(l, "'netmore'") || !strings.Contains(l, "'sshd'") {
			out = append(out, strings.ReplaceAll(l, replace, with))
		}
	}
	return strings.Join(out, "\n")
}

func TestFail2banChecks(t *testing.T) {
	debian := func(f *fixture) string { return f.testdata("f2b-dump-debian.txt") }
	for _, tc := range []struct {
		name  string
		setup func(f *fixture)
		want  []string
		has   string // substring of the first finding's message or fix
	}{
		{"healthy", func(*fixture) {}, nil, ""},
		{"disabled by an override", func(f *fixture) {
			f.file("/etc/fail2ban/jail.d/zz-local.local", "[netmore]\nenabled = false\n")
			f.cmd("fail2ban-client -d", netmoreOnly(debian(f), "'netmore'", "'other'"), nil)
		}, []string{"fail2ban.jail-missing"}, "/etc/fail2ban/jail.d/zz-local.local"},
		{"never installed", func(f *fixture) {
			os.Remove(filepath.Join(f.root, "/etc/fail2ban/jail.d/netmore.conf"))
			f.cmd("fail2ban-client -d", netmoreOnly(debian(f), "'netmore'", "'other'"), nil)
		}, []string{"fail2ban.jail-missing"}, "make install-fail2ban"},
		{"log file missing", func(f *fixture) {
			f.cfg.Fail2ban.Enabled = false // still dangerous for fail2ban itself
			var d []string
			for _, l := range strings.Split(debian(f), "\n") {
				if !strings.Contains(l, "addlogpath', '/var/log/netmore") {
					d = append(d, l)
				}
			}
			f.cmd("fail2ban-client -d", strings.Join(d, "\n"), nil)
		}, []string{"fail2ban.logfile-missing"}, "other jails"},
		{"log file missing, logpath left empty", func(f *fixture) {
			f.cfg.Fail2ban.Enabled = false
			f.file("/etc/fail2ban/jail.d/netmore.local", "[netmore]\nlogpath =\n")
			var d []string
			for _, l := range strings.Split(debian(f), "\n") {
				if !strings.Contains(l, "addlogpath', '/var/log/netmore") {
					d = append(d, l)
				}
			}
			f.cmd("fail2ban-client -d", strings.Join(d, "\n"), nil)
		}, []string{"fail2ban.logfile-missing"}, "other jails"},
		{"not running", func(f *fixture) { os.RemoveAll(filepath.Join(f.root, "/proc/20")) }, []string{"fail2ban.not-running"}, ""},
		{"systemctl says inactive", func(f *fixture) {
			f.env.Systemd = true
			f.exe("systemctl").cmd("systemctl is-active fail2ban.service", "inactive\n", errors.New("exit status 3"))
		}, []string{"fail2ban.not-running"}, ""},
		{"client missing", func(f *fixture) { os.Remove(filepath.Join(f.root, "/usr/bin/fail2ban-client")) }, []string{"fail2ban.client-missing"}, ""},
		{"unprivileged client mode", func(f *fixture) { f.env.UID = 1000 }, []string{"fail2ban.unprivileged-client"}, "mode: log"},
		// `sudo make install-unprivileged` runs the doctor as root right
		// after installing the drop-in that changes the service's user.
		{"service runs unprivileged, doctor as root", func(f *fixture) {
			serviceAs(f, "User=netmore\nDynamicUser=no\n", "/etc/systemd/system/netmore.service.d/unprivileged.conf", "[Service]\nUser=netmore\nGroup=netmore\n")
		}, []string{"fail2ban.unprivileged-client"}, "sudo rm /etc/systemd/system/netmore.service.d/unprivileged.conf"},
		{"service runs unprivileged, log mode", func(f *fixture) {
			f.cfg.Fail2ban.Mode = "log"
			serviceAs(f, "User=netmore\nDynamicUser=no\n", "/etc/systemd/system/netmore.service.d/unprivileged.conf", "[Service]\nUser=netmore\n")
		}, nil, ""},
		{"service with DynamicUser", func(f *fixture) {
			serviceAs(f, "User=\nDynamicUser=yes\n", "/etc/systemd/system/netmore.service.d/override.conf", "[Service]\nDynamicUser=yes\n")
		}, []string{"fail2ban.unprivileged-client"}, "override.conf"},
		{"service runs as root, doctor as a user", func(f *fixture) {
			f.env.UID = 1000
			serviceAs(f, "User=\nDynamicUser=no\n", "", "")
		}, nil, ""},
		{"maxretry in log mode", func(f *fixture) {
			f.cfg.Fail2ban.Mode = "log"
			f.file("/etc/fail2ban/jail.local", "[netmore]\nmaxretry = 3\n")
			f.cmd("fail2ban-client -d", strings.Replace(debian(f), "['set', 'netmore', 'maxretry', 1]", "['set', 'netmore', 'maxretry', 3]", 1), nil)
		}, []string{"fail2ban.maxretry"}, "/etc/fail2ban/jail.local"},
		{"maxretry ignored in client mode", func(f *fixture) {
			f.cmd("fail2ban-client -d", strings.Replace(debian(f), "['set', 'netmore', 'maxretry', 1]", "['set', 'netmore', 'maxretry', 3]", 1), nil)
		}, nil, ""},
		{"other logpath", func(f *fixture) {
			f.cfg.Fail2ban.Mode = "both"
			f.cfg.Fail2ban.LogPath = "/var/log/netmore/other.log"
			f.file("/var/log/netmore/other.log", "")
		}, []string{"fail2ban.logpath"}, ""},
		{"systemd backend", func(f *fixture) {
			f.cfg.Fail2ban.Mode = "log"
			f.cmd("fail2ban-client -d", strings.Replace(debian(f), "['add', 'netmore', 'polling']", "['add', 'netmore', 'systemd']", 1), nil)
		}, []string{"fail2ban.backend"}, ""},
		{"only a mail action", func(f *fixture) {
			f.cmd("fail2ban-client -d", netmoreOnly(debian(f), "'nftables'", "'sendmail-whois'"), nil)
		}, []string{"fail2ban.action-nonblocking"}, ""},
		{"nft missing", func(f *fixture) { os.Remove(filepath.Join(f.root, "/usr/bin/nft")) }, []string{"fail2ban.action-tool"}, "nft"},
		{"ufw action, UFW off", func(f *fixture) {
			f.cmd("fail2ban-client -d", f.testdata("f2b-dump-ufw.txt"), nil)
			f.file("/etc/ufw/ufw.conf", "ENABLED=no\n")
		}, []string{"fail2ban.action-tool"}, "UFW is not enabled"},
		{"CSF flushes iptables", func(f *fixture) {
			f.exe("iptables")
			f.cmd("fail2ban-client -d", f.testdata("f2b-dump-iptables.txt"), nil)
			f.file("/etc/csf/csf.conf", "TESTING = \"0\"\n")
		}, []string{"fail2ban.firewall-flush"}, "command: [csf, -td"},
		{"nftables.service flush ruleset", func(f *fixture) {
			f.file("/etc/systemd/system/sysinit.target.wants/nftables.service", "")
			f.file("/etc/nftables.conf", "#!/usr/sbin/nft -f\nflush ruleset\ntable inet filter {}\n")
		}, []string{"fail2ban.firewall-flush"}, "flush ruleset"},
		{"docker host, input-only ban", func(f *fixture) { f.file("/run/docker.sock", "") },
			[]string{"fail2ban.forward"}, "chain_hook=prerouting, blocktype=drop"},
		{"docker host without nft", func(f *fixture) {
			f.file("/run/docker.sock", "")
			f.exe("iptables")
			os.Remove(filepath.Join(f.root, "/usr/bin/nft"))
			f.cmd("fail2ban-client -d", f.testdata("f2b-dump-iptables.txt"), nil)
		}, []string{"fail2ban.forward"}, "netmore-iptables-raw"},
		{"docker host, prerouting ban", func(f *fixture) {
			f.file("/run/docker.sock", "")
			f.cmd("fail2ban-client -d", strings.ReplaceAll(debian(f), "['chain_hook', 'input']", "['chain_hook', 'prerouting']"), nil)
		}, nil, ""},
		{"kubernetes in IPVS mode", func(f *fixture) {
			f.file("/var/lib/kubelet/config.yaml", "").file("/sys/class/net/kube-ipvs0/type", "1")
		}, nil, ""},
		{"kubernetes with iptables kube-proxy", func(f *fixture) { f.file("/var/lib/kubelet/config.yaml", "") }, []string{"fail2ban.forward"}, "Kubernetes"},
		{"cilium", func(f *fixture) {
			f.file("/var/lib/kubelet/config.yaml", "").file("/sys/class/net/cilium_host/type", "1")
		}, []string{"fail2ban.cilium"}, "eBPF"},
		{"socket in /tmp", func(f *fixture) {
			f.env.Systemd = true
			f.exe("systemctl").cmd("systemctl is-active fail2ban.service", "active\n", nil)
			f.file("/etc/fail2ban/fail2ban.local", "[Definition]\nsocket = /tmp/fail2ban.sock\n")
		}, []string{"fail2ban.socket-sandbox"}, "PrivateTmp"},
		{"socket elsewhere in /run", func(f *fixture) {
			f.env.Systemd = true
			f.exe("systemctl").cmd("systemctl is-active fail2ban.service", "active\n", nil)
			f.file("/etc/fail2ban/fail2ban.local", "[Definition]\nsocket = /run/f2b/fail2ban.sock\n")
		}, nil, ""},
		{"config error", func(f *fixture) {
			f.cmd("fail2ban-client -d", "ERROR  Failed during configuration: Bad value substitution", errors.New("exit status 255"))
		}, []string{"fail2ban.config-error"}, ""},
		{"unreadable config", func(f *fixture) {
			f.cfg.Fail2ban.Mode = "log"
			f.env.UID = 1000
			f.cmd("fail2ban-client -d", "PermissionError: [Errno 13] Permission denied: '/etc/fail2ban/jail.local'", errors.New("exit status 255"))
		}, nil, ""},
		{"short bantime", func(f *fixture) {
			f.cmd("fail2ban-client -d", strings.Replace(debian(f), "['set', 'netmore', 'bantime', '1d']", "['set', 'netmore', 'bantime', '10m']", 1), nil)
		}, []string{"fail2ban.bantime-short"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := f2bHost(t)
			tc.setup(f)
			fs := f.run()
			expect(t, fs, tc.want...)
			if tc.has != "" && len(fs) > 0 && !strings.Contains(fs[0].Message+fs[0].Fix, tc.has) {
				t.Errorf("%q not in %q / %q", tc.has, fs[0].Message, fs[0].Fix)
			}
		})
	}
}

func TestBanLengthChecks(t *testing.T) {
	bantime := func(v string) func(f *fixture) {
		return func(f *fixture) {
			f.cmd("fail2ban-client -d", strings.Replace(f.testdata("f2b-dump-debian.txt"), "['set', 'netmore', 'bantime', '1d']", "['set', 'netmore', 'bantime', "+v+"]", 1), nil)
		}
	}
	version := func(v string) func(f *fixture) {
		return func(f *fixture) {
			f.cmd("fail2ban-client --version", "Fail2Ban v"+v+"\n\nCopyright (c) 2004-2008 Cyril Jaquier, 2008- Fail2Ban Contributors\n", nil)
		}
	}
	for _, tc := range []struct {
		name     string
		setup    []func(f *fixture)
		want     []string
		level    Level  // of the fail2ban.* finding in want
		has      string // in its message or fix
		probesV  bool   // fail2ban-client --version is run
		duration time.Duration
	}{
		// config.Default's 24h and the shipped 1d.
		{name: "stock install"},
		{name: "ban.duration set to the jail's bantime", duration: 24 * time.Hour},
		{name: "ban.duration differs", duration: 8765 * time.Hour,
			want: []string{"fail2ban.ban-duration"}, level: Warn, has: "bantime = 365d 5h"},
		{name: "jail bans for good", duration: 48 * time.Hour, setup: []func(*fixture){bantime("-1")},
			want: []string{"fail2ban.ban-duration"}, level: Warn, has: "for good", probesV: true},
		{name: "bantime.increment", duration: 8765 * time.Hour, setup: []func(*fixture){func(f *fixture) {
			f.cmd("fail2ban-client -d", strings.Replace(f.testdata("f2b-dump-debian.txt"), "['set', 'netmore', 'bantime', '1d']", "['set', 'netmore', 'bantime', '1d']\n['set', 'netmore', 'bantime.increment', True]", 1), nil)
		}}, want: []string{"fail2ban.ban-duration"}, level: Warn, has: "repeat offenders"},
		// The README says to change bantime in netmore.local; ban.duration
		// at its default was never meant for fail2ban.
		{name: "bantime raised, ban.duration left alone", setup: []func(*fixture){bantime("'1w'")}, probesV: true},
		{name: "plus a command that takes the duration", duration: 8765 * time.Hour, setup: []func(*fixture){func(f *fixture) {
			f.cfg.Ban.Command = []string{"csf", "-td", "{net}", "{seconds}"}
			f.exe("csf")
		}}, want: []string{"fail2ban.ban-duration"}, level: Info, has: "applies to ban.command but not to fail2ban"},
		{name: "plus a command that does not", duration: 8765 * time.Hour, setup: []func(*fixture){func(f *fixture) {
			f.cfg.Ban.Command = []string{"ipset", "add", "netmore", "{net}"}
			f.exe("ipset")
		}}, want: []string{"fail2ban.ban-duration"}, level: Warn, has: "does not apply to fail2ban"},
		{name: "plus CrowdSec, ban.duration at its default", setup: []func(*fixture){bantime("'1w'"), func(f *fixture) {
			f.cfg.CrowdSec = crowdsecCfg("")
		}}, want: []string{"crowdsec.login", "fail2ban.ban-duration"}, level: Info, has: "ban.duration (24h) applies to CrowdSec", probesV: true},
		{name: "bantime longer than dbpurgeage, fail2ban 0.10", setup: []func(*fixture){bantime("'365d'"), version("0.10.2")},
			want: []string{"fail2ban.dbpurgeage"}, level: Warn, has: "[Definition]\ndbpurgeage = 365d", probesV: true},
		{name: "bantime longer than dbpurgeage, fail2ban 1.0", setup: []func(*fixture){bantime("'365d'"), version("1.0.2")}, probesV: true},
		{name: "permanent bans, fail2ban 0.10", setup: []func(*fixture){bantime("-1"), version("0.10.2")},
			want: []string{"fail2ban.dbpurgeage"}, level: Warn, has: "dbpurgeage = 3650d", probesV: true},
		{name: "dbpurgeage raised to the bantime", setup: []func(*fixture){version("0.10.2"), func(f *fixture) {
			d := strings.Replace(f.testdata("f2b-dump-debian.txt"), "['set', 'netmore', 'bantime', '1d']", "['set', 'netmore', 'bantime', '365d']", 1)
			f.cmd("fail2ban-client -d", strings.Replace(d, "['set', 'dbpurgeage', '1d']", "['set', 'dbpurgeage', '365d']", 1), nil)
		}}},
		{name: "fail2ban version unknown", setup: []func(*fixture){bantime("'365d'")}, probesV: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := f2bHost(t)
			if tc.duration != 0 {
				f.cfg.Ban.Duration = tc.duration
			}
			for _, s := range tc.setup {
				s(f)
			}
			fs := f.run()
			expect(t, fs, tc.want...)
			for _, id := range tc.want {
				x := find(fs, id)
				if x == nil || x.Area != "fail2ban" {
					continue
				}
				if x.Level != tc.level {
					t.Errorf("%s is %s, want %s", id, x.Level, tc.level)
				}
				if !strings.Contains(x.Message+"\n"+x.Fix, tc.has) {
					t.Errorf("%q not in %q / %q", tc.has, x.Message, x.Fix)
				}
			}
			if probed := slices.Contains(f.ran, "fail2ban-client --version"); probed != tc.probesV {
				t.Errorf("fail2ban-client --version run: %v, want %v", probed, tc.probesV)
			}
		})
	}
}

func TestF2bTime(t *testing.T) {
	for d, want := range map[time.Duration]string{24 * time.Hour: "1d", 8765 * time.Hour: "365d 5h", 90 * time.Minute: "1h 30m", 45 * time.Second: "45s", 0: "0", -time.Second: "-1"} {
		if got := f2bTime(d); got != want {
			t.Errorf("f2bTime(%v) = %q, want %q", d, got, want)
		}
		if d > 0 {
			if back, ok := f2bDuration(f2bTime(d)); !ok || back != d {
				t.Errorf("f2bDuration(%q) = %v %v", f2bTime(d), back, ok)
			}
		}
	}
	for d, want := range map[time.Duration]string{8765 * time.Hour: "8765h", 90 * time.Minute: "1h30m", 10 * time.Minute: "10m", 30 * time.Second: "30s", time.Hour + 30*time.Second: "1h0m30s"} {
		if got := goDuration(d); got != want {
			t.Errorf("goDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestF2bDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"600": 10 * time.Minute, "10m": 10 * time.Minute, "1d 2h": 26 * time.Hour, "-1": -time.Second, "1w": 7 * 24 * time.Hour} {
		if got, ok := f2bDuration(in); !ok || got != want {
			t.Errorf("%q: %v %v", in, got, ok)
		}
	}
	if _, ok := f2bDuration("soon"); ok {
		t.Error("bad value accepted")
	}
}

func TestIniLookup(t *testing.T) {
	f := newFixture(t)
	f.file("/etc/fail2ban/jail.conf", "[DEFAULT]\nbanaction = iptables-multiport\nbackend = auto\n")
	f.file("/etc/fail2ban/jail.d/defaults-debian.conf", "[DEFAULT]\nbanaction = nftables\n")
	f.file("/etc/fail2ban/jail.d/netmore.conf", "[netmore]\nenabled = true # shipped\nlogpath = /var/log/netmore/bans.log\n          /var/log/other.log\n")
	f.file("/etc/fail2ban/jail.d/zz.local", "[netmore]\nenabled = false\n")
	files := iniFiles(filepath.Join(f.root, "/etc/fail2ban"), "jail")
	if v, ok := iniLookup(files, "netmore", "enabled"); !ok || v.Value != "false" || filepath.Base(v.File) != "zz.local" {
		t.Errorf("enabled: %+v", v)
	}
	if v, _ := iniLookup(files, "netmore", "banaction"); v.Value != "nftables" || v.Section != "DEFAULT" {
		t.Errorf("banaction from DEFAULT: %+v", v)
	}
	if v, _ := iniLookup(files, "netmore", "logpath"); v.Value != "/var/log/netmore/bans.log\n/var/log/other.log" {
		t.Errorf("continuation: %q", v.Value)
	}
}

func TestSSHChecks(t *testing.T) {
	journal := `{"__REALTIME_TIMESTAMP":"` + strconv.FormatInt(testNow.UnixMicro(), 10) + `","MESSAGE":"Accepted publickey for root"}`
	for _, tc := range []struct {
		name  string
		setup func(f *fixture)
		want  []string
	}{
		{"no sshd at all", func(*fixture) {}, nil},
		{"sshd without any log", func(f *fixture) { f.file("/etc/ssh/sshd_config", "Port 22\n") }, []string{"ssh.no-source"}},
		{"messages file suggested", func(f *fixture) {
			f.exe("sshd").file("/var/log/messages", "Nov 19 11:00:01 web1 sshd[42]: Accepted password for root from 192.0.2.1 port 4000 ssh2\n")
		}, []string{"ssh.no-source"}},
		{"journal only", func(f *fixture) {
			f.exe("sshd", "journalctl").file("/var/log/journal/x/system.journal", "")
			f.cmd("journalctl -n 1 -o json --no-pager SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth", journal, nil)
		}, nil},
		{"stale auth.log", func(f *fixture) {
			f.exe("sshd", "journalctl").file("/var/log/journal/x/system.journal", "")
			f.file("/var/log/auth.log", "Nov 19 08:00:01 web1 sshd[42]: Accepted password for root from 192.0.2.1 port 4000 ssh2\n")
			if err := os.Chtimes(filepath.Join(f.root, "/var/log/auth.log"), testNow.Add(-3*time.Hour), testNow.Add(-3*time.Hour)); err != nil {
				f.t.Fatal(err)
			}
			f.cmd("journalctl -n 1 -o json --no-pager SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth", journal, nil)
		}, []string{"ssh.file-stale"}},
		{"quiet but live auth.log", func(f *fixture) {
			f.exe("sshd", "journalctl").file("/var/log/journal/x/system.journal", "")
			f.file("/var/log/auth.log", "Nov 19 11:59:01 web1 CRON[9]: pam_unix(cron:session): session opened\n")
			if err := os.Chtimes(filepath.Join(f.root, "/var/log/auth.log"), testNow.Add(-time.Minute), testNow.Add(-time.Minute)); err != nil {
				f.t.Fatal(err)
			}
			f.cmd("journalctl -n 1 -o json --no-pager SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth", journal, nil)
		}, nil},
		{"journal permission", func(f *fixture) {
			f.exe("sshd", "journalctl").file("/var/log/journal/x/system.journal", "")
			f.cmd("journalctl -n 1 -o json --no-pager SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth",
				"Hint: You are currently not seeing messages from other users and the system.\n", nil)
		}, []string{"ssh.journal-denied"}},
		{"journal storage none", func(f *fixture) {
			f.exe("sshd", "journalctl").file("/run/log/journal/x", "")
			f.file("/etc/systemd/journald.conf", "[Journal]\nStorage=auto\n").file("/etc/systemd/journald.conf.d/10-ship.conf", "[Journal]\nStorage=none\n")
			f.cmd("journalctl -n 1 -o json --no-pager SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session SYSLOG_IDENTIFIER=sshd-auth", "", nil)
		}, []string{"ssh.journal-storage-none"}},
		{"sshd -T quiet", func(f *fixture) {
			f.exe("sshd").file("/var/log/auth.log", "")
			var many strings.Builder
			for i := range 20 {
				many.WriteString("option" + strconv.Itoa(i) + " value\n")
			}
			f.cmd("sshd -T", many.String()+"loglevel QUIET\nsyslogfacility AUTH\n", nil)
		}, []string{"sshd.loglevel"}},
		{"facility via Include", func(f *fixture) {
			f.exe("sshd").file("/var/log/auth.log", "")
			f.file("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nSyslogFacility AUTH\n")
			f.file("/etc/ssh/sshd_config.d/50-local.conf", "SyslogFacility LOCAL7\nMatch User backup\n  LogLevel QUIET\n")
		}, []string{"sshd.facility"}},
		{"tailscale ssh", func(f *fixture) {
			f.file("/etc/ssh/sshd_config", "").file("/var/log/auth.log", "").exe("tailscale").procs("tailscaled")
			f.cmd("tailscale debug prefs", `{"RunSSH": true, "WantRunning": true}`, nil)
		}, []string{"ssh.tailscale"}},
		{"gcp without IAP allowlisted", func(f *fixture) {
			f.file("/etc/ssh/sshd_config", "").file("/var/log/auth.log", "").file("/sys/class/dmi/id/product_name", "Google Compute Engine\n")
		}, []string{"ssh.gcp-iap"}},
		{"gcp with IAP allowlisted", func(f *fixture) {
			f.file("/etc/ssh/sshd_config", "").file("/var/log/auth.log", "").file("/sys/class/dmi/id/product_name", "Google Compute Engine\n")
			f.cfg.Allowlist = []string{"35.235.240.0/20"}
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.cfg.Capture.Enabled = false
			tc.setup(f)
			expect(t, f.run(), tc.want...)
		})
	}
}

func TestCaptureChecks(t *testing.T) {
	route := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
	for _, tc := range []struct {
		name  string
		setup func(f *fixture)
		want  []string
	}{
		{"auto", func(*fixture) {}, nil},
		{"configured interface missing", func(f *fixture) { f.cfg.Interfaces = []string{"ens3"} }, []string{"capture.interface-missing", "capture.not-default-route"}},
		{"capturing on docker0", func(f *fixture) { f.cfg.Interfaces = []string{"docker0"} }, []string{"capture.not-default-route"}},
		{"second public NIC", func(f *fixture) {
			f.env.Addrs = func() (map[string][]netip.Addr, error) {
				return map[string][]netip.Addr{"eth0": {netip.MustParseAddr("203.0.113.5")}, "eth1": {netip.MustParseAddr("198.51.100.9")},
					"eth2": {netip.MustParseAddr("10.0.0.5")}, "tailscale0": {netip.MustParseAddr("100.101.102.103")}, "docker0": {netip.MustParseAddr("172.17.0.1")}}, nil
			}
		}, []string{"capture.uncaptured"}},
		{"xdp", func(f *fixture) { f.env.XDP = func(i string) (bool, error) { return i == "eth0", nil } }, []string{"capture.xdp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.cfg.SSH.Enabled = false
			f.file("/proc/net/route", route).file("/sys/class/net/eth0/type", "1").file("/sys/class/net/docker0/type", "1")
			tc.setup(f)
			fs := f.run()
			expect(t, fs, tc.want...)
			if u := find(fs, "capture.uncaptured"); u != nil && (!strings.Contains(u.Message, "eth1") || strings.Contains(u.Message, "eth2") || strings.Contains(u.Message, "tailscale0")) {
				t.Errorf("uncaptured lists the wrong interfaces: %s", u.Message)
			}
		})
	}
}

func TestCrowdSecChecks(t *testing.T) {
	bouncer := "mode: iptables\niptables_chains:\n  - INPUT\n"
	for _, tc := range []struct {
		name  string
		setup func(f *fixture)
		want  []string
	}{
		{"installed, unused", func(f *fixture) { f.file("/etc/crowdsec/config.yaml", "") }, []string{"crowdsec.available"}},
		{"bad credentials", func(f *fixture) {
			f.cfg.CrowdSec.Enabled = true
			f.cfg.CrowdSec.Credentials = "/nonexistent.yaml"
		}, []string{"crowdsec.login"}},
		{"agent credentials and no bouncer", func(f *fixture) {
			f.cfg.CrowdSec = crowdsecCfg("/etc/crowdsec/local_api_credentials.yaml")
			f.exe("cscli").cmd("cscli bouncers list -o json", f.testdata("cscli-bouncers.json"), nil)
		}, []string{"crowdsec.agent-credentials", "crowdsec.login", "crowdsec.no-bouncer"}},
		{"docker host, INPUT-only bouncer", func(f *fixture) {
			f.cfg.CrowdSec = crowdsecCfg("")
			f.file("/run/docker.sock", "").file(csBouncerConf, bouncer)
		}, []string{"crowdsec.login", "crowdsec.bouncer-forward"}},
		{"bouncer .local adds DOCKER-USER", func(f *fixture) {
			f.cfg.CrowdSec = crowdsecCfg("")
			f.file("/run/docker.sock", "").file(csBouncerConf, bouncer).file(csBouncerConf+".local", "iptables_chains:\n  - INPUT\n  - DOCKER-USER\n")
		}, []string{"crowdsec.login"}},
		{"nftables bouncer without hooks", func(f *fixture) {
			f.cfg.CrowdSec = crowdsecCfg("")
			f.file("/run/docker.sock", "").file(csBouncerConf, "mode: nftables\n")
		}, []string{"crowdsec.login", "crowdsec.bouncer-forward"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
			tc.setup(f)
			expect(t, f.run(), tc.want...)
		})
	}
}

// A LAPI on a closed local port: login fails fast without network access.
func crowdsecCfg(cred string) crowdsec.Config {
	return crowdsec.Config{Enabled: true, URL: "http://127.0.0.1:1", Login: "netmore", Password: "x", Credentials: cred, Whitelists: "-"}
}

func TestBanCommandChecks(t *testing.T) {
	f := newFixture(t)
	f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
	f.cfg.Ban.Command = []string{"csf", "-td", "{ip}"}
	expect(t, f.run(), "ban.command-missing")
	f.exe("csf")
	f.env.Systemd = true
	expect(t, f.run(), "ban.command-sandbox")
	f.file("/etc/systemd/system/netmore.service.d/csf.conf", "[Service]\nReadWritePaths=/etc/csf /var/lib/csf\n")
	expect(t, f.run())
}

func TestNotifyChecks(t *testing.T) {
	f := newFixture(t)
	f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
	f.cfg.Notify.Targets = []notify.TargetConfig{{Topic: "x"}, {Type: "email", SMTPHost: "mail.example.com", From: "a@example.com", To: []string{"b@example.com"}}, {Type: "command", Command: []string{"true"}}}
	f.dials["ntfy.sh:443"] = &net.OpError{Op: "dial", Err: errors.New("i/o timeout")}
	fs := f.run()
	expect(t, fs, "notify.unreachable")
	if !strings.Contains(fs[0].Message, "ntfy.sh") || !strings.Contains(fs[0].Fix, "HTTPS_PROXY") {
		t.Errorf("%+v", fs[0])
	}
	f.file("/etc/ufw/ufw.conf", "ENABLED=yes\n").file("/etc/default/ufw", "DEFAULT_OUTPUT_POLICY=\"DROP\"\n")
	if fs := f.run(); !strings.Contains(fs[0].Fix, "UFW denies outgoing") {
		t.Errorf("ufw cause missing: %s", fs[0].Fix)
	}
	f.env.Proxy = func(r *http.Request) (*url.URL, error) { return url.Parse("http://proxy.corp:3128") }
	f.dials["proxy.corp:3128"] = errors.New("connection refused")
	delete(f.dials, "ntfy.sh:443")
	if fs := f.run(); len(fs) != 1 || !strings.Contains(fs[0].Message, "proxy.corp:3128") {
		t.Errorf("proxy: %v", fs)
	}
}

func TestLogrotateChecks(t *testing.T) {
	f := newFixture(t)
	f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
	f.file("/etc/logrotate.conf", "weekly\ninclude /etc/logrotate.d\n/var/log/wtmp {\n monthly\n}\n")
	f.file("/etc/logrotate.d/netmore", "/var/lib/netmore/events.jsonl {\n}\n")
	f.file("/etc/logrotate.d/netmore.dpkg-old", "/var/lib/netmore/events.jsonl {\n}\n")
	expect(t, f.run())
	f.file("/etc/logrotate.d/everything", "/var/log/*.log /var/lib/*/*.jsonl {\n  daily\n}\n")
	expect(t, f.run(), "logrotate.duplicate")
	os.Remove(filepath.Join(f.root, "/etc/logrotate.d/everything"))
	os.Remove(filepath.Join(f.root, "/etc/logrotate.d/netmore"))
	expect(t, f.run(), "logrotate.missing")
}

func TestShipperAccess(t *testing.T) {
	setup := func(t *testing.T, conf string) *fixture {
		f := newFixture(t)
		f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
		f.file("/etc/vector/vector.yaml", conf)
		f.file("/var/lib/netmore/events.jsonl", "{}\n")
		if err := os.Chmod(filepath.Join(f.root, "/var/lib/netmore"), 0o750); err != nil {
			f.t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(f.root, "/var/lib/netmore/events.jsonl"), 0o640); err != nil {
			f.t.Fatal(err)
		}
		f.file("/etc/passwd", "root:x:0:0::/root:/bin/sh\nvector:x:999:999::/var/lib/vector:/usr/sbin/nologin\n")
		f.file("/etc/group", "root:x:0:\nvector:x:999:\n")
		return f
	}
	f := setup(t, "sources:\n  netmore:\n    type: file\n    include: [/var/lib/netmore/events.jsonl]\n")
	expect(t, f.run(), "logging.vector.access")
	if fs := f.run(); !strings.Contains(fs[0].Fix, "setfacl -m u:vector:rx /var/lib/netmore") {
		t.Errorf("fix %q", fs[0].Fix)
	}

	f = setup(t, "include = [\"/var/lib/netmore/*.jsonl\"]\n")
	expect(t, f.run(), "logging.vector.access")

	f = setup(t, "sources: {}\n")
	expect(t, f.run())

	f = setup(t, "include: [/var/lib/netmore/events.jsonl]\n")
	f.env.ACL = func(p string) ([]ACLEntry, error) {
		return []ACLEntry{{Tag: aclUserObj, Perm: 7}, {Tag: aclUser, Perm: 5, ID: 999}, {Tag: aclGroupObj, Perm: 5}, {Tag: aclMask, Perm: 5}, {Tag: aclOther}}, nil
	}
	expect(t, f.run())
	f.env.ACL = func(p string) ([]ACLEntry, error) {
		return []ACLEntry{{Tag: aclUserObj, Perm: 7}, {Tag: aclUser, Perm: 5, ID: 999}, {Tag: aclMask, Perm: 0}, {Tag: aclOther}}, nil
	}
	expect(t, f.run(), "logging.vector.access") // the mask removes the grant

	// The unit adds the file's group, or grants CAP_DAC_READ_SEARCH.
	f = setup(t, "include: [/var/lib/netmore/events.jsonl]\n")
	st, _ := os.Stat(filepath.Join(f.root, "/var/lib/netmore/events.jsonl"))
	gid := st.Sys().(*syscall.Stat_t).Gid
	f.file("/etc/group", "root:x:0:\nvector:x:999:\nlogs:x:"+strconv.FormatUint(uint64(gid), 10)+":\n")
	f.env.Systemd = true
	f.exe("systemctl").cmd("systemctl show -p User -p SupplementaryGroups -p AmbientCapabilities -p LoadState vector.service", "User=vector\nSupplementaryGroups=logs\nAmbientCapabilities=\nLoadState=loaded\n", nil)
	expect(t, f.run())
	f.cmd("systemctl show -p User -p SupplementaryGroups -p AmbientCapabilities -p LoadState vector.service", "User=vector\nSupplementaryGroups=\nAmbientCapabilities=cap_dac_read_search\nLoadState=loaded\n", nil)
	expect(t, f.run())
}

func TestShipperGlobReference(t *testing.T) {
	for conf, want := range map[string]string{
		"path => '/var/lib/netmore/events.jsonl'": "/var/lib/netmore/events.jsonl",
		"[monitor:///var/lib/netmore/]":           "",
		"include: [/var/lib/netmore/*.jsonl]":     "/var/lib/netmore/*.jsonl",
		"file_path /var/lib/netmore":              "/var/lib/netmore",
		"paths: [/var/lib/netmore/**]":            "/var/lib/netmore/**",
		"paths: [/var/log/*.log]":                 "",
	} {
		if got := referencesPath(conf, "/var/lib/netmore/events.jsonl"); got != want {
			t.Errorf("%q: got %q want %q", conf, got, want)
		}
	}
}

func TestUnitShadowed(t *testing.T) {
	f := newFixture(t)
	f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
	f.file("/etc/systemd/system/netmore.service", "[Service]\n")
	expect(t, f.run())
	f.file("/usr/local/lib/systemd/system/netmore.service", "[Service]\n")
	expect(t, f.run(), "systemd.unit-shadowed")
}

func TestUpgradeFailed(t *testing.T) {
	const state = "failed=abc1234def5678abc1234def5678abc1234def56\n" +
		"reason=abc1234def56 rejects /etc/netmore/netmore.yaml (netmore check-config)\n" +
		"time=2026-11-19T04:12:00Z\nretry=sudo netmore-upgrade main\n"
	// The current location, and the one earlier netmore-upgrade versions use.
	for _, path := range []string{upgradeState, legacyUpgradeState} {
		f := newFixture(t)
		f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
		expect(t, f.run())
		f.file(path, state)
		fs := f.run()
		expect(t, fs, "upgrade.failed")
		got := find(fs, "upgrade.failed")
		for _, want := range []string{"abc1234def56", "rejects /etc/netmore/netmore.yaml", "2026-11-19"} {
			if !strings.Contains(got.Message, want) {
				t.Errorf("%s: message %q lacks %q", path, got.Message, want)
			}
		}
		if !strings.Contains(got.Fix, "sudo netmore-upgrade main") || !strings.Contains(got.Fix, "journalctl -u netmore-upgrade") {
			t.Errorf("%s: fix %q lacks the retry command or the journal", path, got.Fix)
		}
	}
	// The netmore user owns /var/lib/netmore when the service runs
	// unprivileged: a symlink there is not followed.
	f := newFixture(t)
	f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
	f.file("/elsewhere", state)
	f.file("/var/lib/netmore/events.jsonl", "")
	if err := os.Symlink(filepath.Join(f.root, "/elsewhere"), filepath.Join(f.root, legacyUpgradeState)); err != nil {
		t.Fatal(err)
	}
	expect(t, f.run())
}

// Fixture files belong to the user running the tests.
func init() { rootUID = uint32(os.Getuid()) }

func TestConfigFileChecks(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	if gid == 0 {
		t.Skip("the group checks need a group other than root")
	}
	for _, tc := range []struct {
		name           string
		group          string // the name of the files' group
		dir, yaml, env os.FileMode
		want           []string
		says           string
	}{
		{"as installed", "netmore", 0o750, 0o640, 0o600, nil, ""},
		{"env world-readable behind a closed directory", "netmore", 0o750, 0o640, 0o604, nil, ""},
		{"env world-readable", "netmore", 0o755, 0o640, 0o604, []string{"config.secrets-readable"}, "netmore.env can be read by every user"},
		{"config world-readable", "netmore", 0o755, 0o644, 0o600, []string{"config.secrets-readable"}, "netmore.yaml can be read by every user"},
		{"group-readable by another group", "adm", 0o750, 0o640, 0o640, []string{"config.secrets-readable", "config.secrets-readable"}, "group adm"},
		{"directory world-writable", "netmore", 0o777, 0o640, 0o600, []string{"config.writable"}, "/etc/netmore can be changed by group netmore and every user"},
		{"config group-writable", "netmore", 0o750, 0o660, 0o600, []string{"config.writable"}, "netmore.yaml can be changed by group netmore"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
			f.file("/etc/passwd", fmt.Sprintf("admin:x:%d:%d::/home/admin:/bin/sh\n", uid, gid))
			f.file("/etc/group", fmt.Sprintf("root:x:0:\n%s:x:%d:\n", tc.group, gid))
			f.file(configFile, "hostname: web1\n").file(envFile, "TOKEN=x\n")
			for p, m := range map[string]os.FileMode{configDir: tc.dir, configFile: tc.yaml, envFile: tc.env} {
				if err := os.Chmod(filepath.Join(f.root, p), m); err != nil {
					t.Fatal(err)
				}
			}
			fs := f.run()
			expect(t, fs, tc.want...)
			if tc.says != "" && !slices.ContainsFunc(fs, func(f Finding) bool { return strings.Contains(f.Message, tc.says) }) {
				t.Errorf("no finding says %q", tc.says)
			}
		})
	}

	// Owned by a user who is not root.
	f := newFixture(t)
	f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
	f.file("/etc/passwd", fmt.Sprintf("admin:x:%d:%d::/home/admin:/bin/sh\n", uid, gid))
	f.file("/etc/group", fmt.Sprintf("netmore:x:%d:\n", gid))
	f.file(configFile, "hostname: web1\n")
	if err := os.Chmod(filepath.Join(f.root, configDir), 0o750); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(f.root, configFile), 0o640); err != nil {
		f.t.Fatal(err)
	}
	rootUID++
	defer func() { rootUID-- }()
	fs := f.run()
	expect(t, fs, "config.writable", "config.writable")
	if w := find(fs, "config.writable"); !strings.Contains(w.Message, "its owner admin") || !strings.Contains(w.Fix, "sudo chown root") {
		t.Errorf("%+v", w)
	}
}

func TestWebStoreACL(t *testing.T) {
	granted := []ACLEntry{{Tag: aclUserObj, Perm: 7}, {Tag: aclGroupObj, Perm: 5}, {Tag: aclGroup, Perm: 5, ID: 990}, {Tag: aclMask, Perm: 5}, {Tag: aclOther}}
	setup := func(t *testing.T, acl []ACLEntry) *fixture {
		f := newFixture(t)
		f.cfg.SSH.Enabled, f.cfg.Capture.Enabled = false, false
		f.env.Systemd = true
		f.file("/var/lib/netmore/events.jsonl", "{}\n")
		f.file("/etc/group", "root:x:0:\nnetmore-readers:x:990:\n")
		f.file("/usr/local/share/netmore/web-installed", "make install-web installed netmore-web\n")
		f.env.ACL = func(p string) ([]ACLEntry, error) {
			if p != filepath.Join(f.root, "/var/lib/netmore") {
				t.Errorf("ACL of %s", p)
			}
			return acl, nil
		}
		return f
	}

	expect(t, setup(t, granted).run())

	// No ACL at all: systemd-tmpfiles did not run, or the file system has
	// no POSIX ACLs.
	f := setup(t, nil)
	fs := f.run()
	expect(t, fs, "web.store-access")
	if w := find(fs, "web.store-access"); w == nil || !strings.Contains(w.Fix, "systemd-tmpfiles --create netmore-web.conf") || !strings.Contains(w.Fix, "acltype=posixacl") {
		t.Errorf("%+v", w)
	}

	// An entry for another group, a mask that removes the grant.
	expect(t, setup(t, []ACLEntry{{Tag: aclUserObj, Perm: 7}, {Tag: aclGroup, Perm: 5, ID: 991}, {Tag: aclMask, Perm: 5}, {Tag: aclOther}}).run(), "web.store-access")
	expect(t, setup(t, []ACLEntry{{Tag: aclUserObj, Perm: 7}, {Tag: aclGroup, Perm: 5, ID: 990}, {Tag: aclMask, Perm: 0}, {Tag: aclOther}}).run(), "web.store-access")

	// The group itself is missing.
	f = setup(t, granted)
	f.file("/etc/group", "root:x:0:\n")
	fs = f.run()
	expect(t, fs, "web.store-access")
	if w := find(fs, "web.store-access"); w == nil || !strings.Contains(w.Fix, "systemd-sysusers netmore-web.conf") {
		t.Errorf("%+v", w)
	}

	// Nothing to check: the frontend is not installed, or not by make
	// install-web on a systemd host.
	f = setup(t, nil)
	os.Remove(filepath.Join(f.root, "/usr/local/share/netmore/web-installed"))
	expect(t, f.run())
	f = setup(t, nil)
	f.env.Systemd = false
	expect(t, f.run())
	f = setup(t, nil)
	f.env.InContainer = true
	expect(t, f.run(), "env.container")
}
