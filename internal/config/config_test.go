package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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
	if !c.Fail2ban.Enabled || c.Fail2ban.Mode != "log" || c.Fail2ban.Jail != "netmore" || len(c.Ban.On) != 3 {
		t.Errorf("fail2ban %+v, ban %+v", c.Fail2ban, c.Ban)
	}
	if !c.BanEnabled() || c.Ban.Duration != 24*time.Hour || c.Ban.Recheck != 10*time.Minute || c.Ban.MinSeverity != "medium" {
		t.Errorf("ban %+v", c.Ban)
	}
}

// fail2ban.on, fail2ban.min_severity and fail2ban.recheck predate the ban
// section and keep working.
func TestLegacyFail2banTriggers(t *testing.T) {
	load := func(y string) *Config {
		t.Helper()
		path := filepath.Join(t.TempDir(), "netmore.yaml")
		os.WriteFile(path, []byte(y), 0o600)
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
	if !c.BanEnabled() || len(c.Ban.On) != 3 {
		t.Errorf("command backend: %+v", c.Ban)
	}
	path := filepath.Join(t.TempDir(), "bad.yaml")
	os.WriteFile(path, []byte("ban:\n  on: [scan_reprot]\nfail2ban:\n  mode: clinet\n"), 0o600)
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
