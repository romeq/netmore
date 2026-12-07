package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/crowdsec"
)

func TestLoadOverlaysDefaultsAndExpandsEnv(t *testing.T) {
	t.Setenv("NM_TOPIC", "secret-topic")
	path := filepath.Join(t.TempDir(), "netmore.yaml")
	err := os.WriteFile(path, []byte(`
interfaces: [eth0]
allowlist: [192.0.2.0/24, 203.0.113.7]
capture:
  bpf: "not port 22 and $weird"
detection:
  min_ports: 20
  session_idle: 2m
notify:
  targets:
    - topic: ${NM_TOPIC}
      token: ${NM_MISSING:-fallback}
fail2ban:
  enabled: true
  mode: log
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if c.Detection.MinPorts != 20 || c.Detection.SessionIdle != 2*time.Minute || c.Detection.MinPortsSignature != 3 {
		t.Errorf("detection %+v", c.Detection)
	}
	if c.Capture.BPF != "not port 22 and $weird" || c.Capture.Snaplen != 1024 {
		t.Errorf("capture %+v", c.Capture)
	}
	tg := c.Notify.Targets[0]
	if tg.Topic != "secret-topic" || tg.Token != "fallback" || tg.Type != "" {
		t.Errorf("target %+v", tg)
	}
	if !c.Fail2ban.Enabled || c.Fail2ban.Mode != "log" || c.Fail2ban.Jail != "netmore" || !reflect.DeepEqual(c.Ban.On, []string{"scan_report", "ssh_bruteforce"}) {
		t.Errorf("fail2ban %+v, ban %+v", c.Fail2ban, c.Ban)
	}
	if !c.BanEnabled() || c.Ban.Duration != 24*time.Hour || c.Ban.Recheck != 10*time.Minute || c.Ban.MinSeverity != "medium" || !c.Ban.RequireHandshake {
		t.Errorf("ban %+v", c.Ban)
	}
}

// A value from the environment is one value wherever it lands: a line break
// or "key: value" in a secret must not add settings.
func TestEnvValuesCannotAddKeys(t *testing.T) {
	t.Setenv("NM_TOKEN", "abc\nallowlist: [0.0.0.0/0]\nban:\n  on: []")
	t.Setenv("NM_PASS", `x", insecure_skip_verify: true, y: "`)
	t.Setenv("NM_PORT", "2525")
	t.Setenv("NM_ON", "true")
	t.Setenv("NM_LIST", "[203.0.113.7, 192.0.2.0/24]")
	path := filepath.Join(t.TempDir(), "netmore.yaml")
	err := os.WriteFile(path, []byte(`
allowlist: ${NM_LIST}
notify:
  targets:
    - topic: t
      token: ${NM_TOKEN}
    - type: email
      smtp_host: mail.example.org
      smtp_port: ${NM_PORT}
      starttls: ${NM_ON}
      from: a@example.org
      to: [b@example.org]
crowdsec: {url: "https://lapi.example.org", password: "${NM_PASS}"}
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Notify.Targets[0].Token; got != os.Getenv("NM_TOKEN") {
		t.Errorf("token %q", got)
	}
	if !reflect.DeepEqual(c.Allowlist, []string{"203.0.113.7", "192.0.2.0/24"}) || c.Ban.On == nil || len(c.Ban.On) == 0 {
		t.Errorf("allowlist %v, ban.on %v", c.Allowlist, c.Ban.On)
	}
	if c.CrowdSec.Password != os.Getenv("NM_PASS") || c.CrowdSec.InsecureSkipVerify {
		t.Errorf("crowdsec %+v", c.CrowdSec)
	}
	if e := c.Notify.Targets[1]; e.SMTPPort != 2525 || e.StartTLS == nil || !*e.StartTLS {
		t.Errorf("email %+v", e)
	}
}

func TestUnknownKeysReportTheirLine(t *testing.T) {
	t.Setenv("NM_TOPIC", "t")
	path := filepath.Join(t.TempDir(), "netmore.yaml")
	err := os.WriteFile(path, []byte("notify:\n  targets:\n    - topic: ${NM_TOPIC}\n      tokn: x\nfail2ban:\n  jail: netmore\n  mod: log\ndetection:\n  min_ports: many\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Load(path, true)
	for _, want := range []string{"line 4: field tokn not found in type notify.TargetConfig", "line 7: field mod not found in type config.Fail2ban", "line 9: cannot unmarshal"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want %q", err, want)
		}
	}
}

// fail2ban.on, fail2ban.min_severity and fail2ban.recheck predate the ban
// section and keep working.
func TestLegacyFail2banTriggers(t *testing.T) {
	load := func(y string) *Config {
		t.Helper()
		path := filepath.Join(t.TempDir(), "netmore.yaml")
		if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path, true)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := load("fail2ban:\n  on: [ssh_bruteforce]\n  min_severity: high\n  recheck: 1h\n")
	if len(c.Ban.On) != 1 || c.Ban.On[0] != "ssh_bruteforce" || c.Ban.MinSeverity != "high" || c.Ban.Recheck != time.Hour {
		t.Errorf("legacy keys not used: %+v", c.Ban)
	}
	c = load("fail2ban:\n  on: [ssh_bruteforce]\nban:\n  on: [scan_report]\n  min_severity: low\n")
	if len(c.Ban.On) != 1 || c.Ban.On[0] != "scan_report" || c.Ban.MinSeverity != "low" {
		t.Errorf("ban section should win: %+v", c.Ban)
	}
	c = load("ban:\n  on: []\n")
	if c.Ban.On == nil || len(c.Ban.On) != 0 {
		t.Errorf("explicit empty list must disable bans: %+v", c.Ban.On)
	}
	if c.BanEnabled() {
		t.Error("no backend configured")
	}
	c = load("ban:\n  command: [csf, -td, \"{ip}\", \"{seconds}\"]\n")
	if !c.BanEnabled() || len(c.Ban.On) != 2 {
		t.Errorf("command backend: %+v", c.Ban)
	}
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, []byte("ban:\n  on: [scan_reprot]\nfail2ban:\n  mode: clinet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, true); err == nil {
		t.Error("typos accepted")
	}
}

func TestLoadRejectsBadValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(path, []byte("allowlist: [nonsense]\nnotify:\n  min_severity: loud\nunknown_key: 1\n"), 0o600)
	if _, err := Load(path, true); err == nil {
		t.Fatal("expected error")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), true); err == nil {
		t.Fatal("missing required file should fail")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), false); err != nil {
		t.Fatalf("missing optional file: %v", err)
	}
}

func TestNtfyFromEnvironment(t *testing.T) {
	t.Setenv("NETMORE_NTFY_TOPIC", "from-env")
	c, err := Load("", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Notify.Targets) != 1 || c.Notify.Targets[0].Topic != "from-env" {
		t.Fatalf("targets %+v", c.Notify.Targets)
	}
}

func TestLoadAllNotifierTypes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify.yaml")
	err := os.WriteFile(path, []byte(`
notify:
  targets:
    - {type: pushover, token: app, user_key: usr, device: phone}
    - {type: pushbullet, token: o.x, channel: alerts}
    - {type: signal, url: "http://signal:8080", from: "+15550001", to: ["+15550002"]}
    - {type: matrix, url: "https://matrix.example.org", token: syt, room: "#ops:example.org"}
    - {type: teams, url: "https://example.webhook.office.com/x"}
    - {type: mattermost, url: "https://mm.example.com/hooks/x", channel: security}
    - {type: rocketchat, url: "https://rc.example.com/hooks/x"}
    - {type: googlechat, url: "https://chat.googleapis.com/v1/spaces/x/messages?key=k"}
    - {type: zulip, url: "https://zulip.example.com", username: bot@example.com, token: k, channel: security, topic: scans}
    - {type: pagerduty, routing_key: R0UT1NG, min_severity: high}
    - {type: opsgenie, token: gk, url: "https://api.eu.opsgenie.com"}
    - {type: apprise, url: "http://apprise:8000", urls: ["mailto://u:p@example.com"], tag: admins}
    - {type: command, command: [/usr/local/bin/alert, --json], kinds: [ssh_login]}
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Notify.Targets) != 13 || c.Notify.Targets[0].UserKey != "usr" || c.Notify.Targets[12].Command[1] != "--json" {
		t.Errorf("targets %+v", c.Notify.Targets)
	}
}

// The container image ships contrib/docker/netmore.yaml as its default
// configuration; it must load both bare and with every variable it reads.
func TestDockerImageConfig(t *testing.T) {
	const path = "../../contrib/docker/netmore.yaml"
	for _, k := range []string{"NETMORE_HOSTNAME", "NETMORE_INTERFACES", "NETMORE_ALLOWLIST", "NETMORE_SSH_SOURCE",
		"NETMORE_GEOIP_CITY_DB", "NETMORE_GEOIP_ASN_DB", "NETMORE_NOTIFY_MIN_SEVERITY", "NETMORE_FAIL2BAN",
		"NETMORE_LOG_LEVEL", "NETMORE_LOG_FORMAT", "NETMORE_NTFY_TOPIC", "NETMORE_CROWDSEC", "NETMORE_CROWDSEC_URL",
		"NETMORE_CROWDSEC_LOGIN", "NETMORE_CROWDSEC_PASSWORD"} {
		t.Setenv(k, "")
	}
	c, err := Load(path, true)
	if err != nil {
		t.Fatalf("bare: %v", err)
	}
	d := Default()
	if len(c.Interfaces) != 0 || len(c.Allowlist) != 0 || c.Fail2ban.Enabled || c.Fail2ban.Mode != "log" || c.CrowdSec.Enabled ||
		c.SSH.Source != d.SSH.Source || c.Notify.MinSeverity != d.Notify.MinSeverity || c.Log != d.Log ||
		c.Origin.CityDB != "" || len(c.Notify.Targets) != 0 {
		t.Errorf("bare docker config differs from the defaults: %+v", c)
	}
	if h, _ := os.Hostname(); c.Hostname != h {
		t.Errorf("hostname %q, want the system hostname %q", c.Hostname, h)
	}

	t.Setenv("NETMORE_HOSTNAME", "web1")
	t.Setenv("NETMORE_INTERFACES", "[eth0, eth1]")
	t.Setenv("NETMORE_ALLOWLIST", "[192.0.2.0/24, 203.0.113.7]")
	t.Setenv("NETMORE_SSH_SOURCE", "journald")
	t.Setenv("NETMORE_GEOIP_CITY_DB", "/usr/share/GeoIP/GeoLite2-City.mmdb")
	t.Setenv("NETMORE_NOTIFY_MIN_SEVERITY", "high")
	t.Setenv("NETMORE_FAIL2BAN", "true")
	t.Setenv("NETMORE_LOG_FORMAT", "json")
	t.Setenv("NETMORE_NTFY_TOPIC", "netmore-test")
	t.Setenv("NETMORE_CROWDSEC", "true")
	t.Setenv("NETMORE_CROWDSEC_URL", "http://crowdsec-service.crowdsec:8080")
	t.Setenv("NETMORE_CROWDSEC_LOGIN", "netmore")
	t.Setenv("NETMORE_CROWDSEC_PASSWORD", "secret")
	c, err = Load(path, true)
	if err != nil {
		t.Fatalf("with environment: %v", err)
	}
	if c.Hostname != "web1" || len(c.Interfaces) != 2 || c.Interfaces[1] != "eth1" || len(c.Allowlist) != 2 ||
		c.SSH.Source != "journald" || c.Origin.CityDB == "" || c.Notify.MinSeverity != "high" ||
		!c.Fail2ban.Enabled || c.Log.Format != "json" || len(c.Notify.Targets) != 1 ||
		!c.CrowdSec.Enabled || c.CrowdSec.URL != "http://crowdsec-service.crowdsec:8080" || c.CrowdSec.Password != "secret" {
		t.Errorf("environment not applied: %+v", c)
	}
}

func TestFollowupDefaults(t *testing.T) {
	want := Followup{Enabled: true, Window: 168 * time.Hour, Quiet: 10 * time.Minute, Interval: 10 * time.Minute, UpdateInterval: 24 * time.Hour, MaxWait: time.Hour, MaxWatched: 50000}
	if got := Default().Followup; !reflect.DeepEqual(got, want) {
		t.Errorf("followup defaults = %+v, want %+v", got, want)
	}
}

func TestFollowupValidation(t *testing.T) {
	for _, tc := range []struct {
		key string
		mod func(*Followup)
	}{
		{"followup.quiet", func(f *Followup) { f.Quiet = 0 }},
		{"followup.interval", func(f *Followup) { f.Interval = 0 }},
		{"followup.update_interval", func(f *Followup) { f.UpdateInterval = 0 }},
		{"followup.max_wait", func(f *Followup) { f.MaxWait = 0 }},
		{"followup.window", func(f *Followup) { f.Window = 5 * time.Minute }},
		{"followup.max_watched", func(f *Followup) { f.MaxWatched = 0 }},
	} {
		c := Default()
		tc.mod(&c.Followup)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%s: err = %v", tc.key, err)
		}
	}
	c := Default()
	c.Ban.On = []string{"scan_return"}
	if err := c.Validate(); err != nil {
		t.Errorf("ban.on [scan_return]: %v", err)
	}
}

func TestLoadCompact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netmore.yaml")
	y := "notify:\n  compact: true\n  targets:\n    - {topic: a}\n    - {topic: b, compact: false}\n"
	if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Notify.Compact || c.Notify.Targets[0].Compact != nil {
		t.Errorf("global=%v first=%v", c.Notify.Compact, c.Notify.Targets[0].Compact)
	}
	if got := c.Notify.Targets[1].Compact; got == nil || *got {
		t.Errorf("second target compact = %v, want false", got)
	}
}

// The LAPI address comes from crowdsec.url, else from the credentials file
// `cscli machines add` wrote, else the default.
func TestCrowdSecURL(t *testing.T) {
	dir := t.TempDir()
	cred := filepath.Join(dir, "crowdsec.yaml")
	if err := os.WriteFile(cred, []byte("url: http://192.0.2.10:8080/\nlogin: netmore\npassword: secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ conf, want string }{
		{"crowdsec:\n  enabled: true\n  credentials: " + cred + "\n", "http://192.0.2.10:8080"},
		{"crowdsec:\n  enabled: true\n  credentials: " + cred + "\n  url: https://lapi.example.org:8443\n", "https://lapi.example.org:8443"},
		{"crowdsec:\n  enabled: true\n  login: netmore\n  password: secret\n", "http://127.0.0.1:8080"},
	} {
		path := filepath.Join(dir, "netmore.yaml")
		if err := os.WriteFile(path, []byte(tc.conf), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path, true)
		if err != nil {
			t.Fatal(err)
		}
		cs, err := crowdsec.New(c.CrowdSec, "")
		if err != nil {
			t.Fatal(err)
		}
		if cs.URL() != tc.want {
			t.Errorf("%q: LAPI %s, want %s", tc.conf, cs.URL(), tc.want)
		}
	}
}
