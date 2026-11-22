package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/romeq/netmore/internal/crowdsec"
)

const csBouncerConf = "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"

func (d *doctor) checkCrowdSec(ctx context.Context) {
	c := d.cfg.CrowdSec
	if !c.Enabled {
		if d.facts.crowdsecInstalled && !d.env.InContainer {
			d.info("crowdsec.available", "CrowdSec is installed but NetMore does not send it bans.",
				"sudo cscli machines add netmore --auto -f /etc/netmore/crowdsec.yaml, then set\ncrowdsec:\n  enabled: true\n  credentials: /etc/netmore/crowdsec.yaml")
		}
		return
	}
	if c.Credentials == "/etc/crowdsec/local_api_credentials.yaml" {
		d.warn("crowdsec.agent-credentials", "crowdsec.credentials is the CrowdSec agent's own machine login: NetMore's logins replace that machine's scenario list and its alerts look like the agent's.",
			"Give NetMore its own machine: sudo cscli machines add netmore --auto -f /etc/netmore/crowdsec.yaml, and set crowdsec.credentials: /etc/netmore/crowdsec.yaml")
	}
	cl, err := crowdsec.New(c, "doctor")
	if err == nil {
		lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = cl.Login(lctx)
		cancel()
		cl.Close()
	}
	if err != nil {
		d.warn("crowdsec.login", "NetMore cannot log in to the CrowdSec LAPI: "+err.Error(),
			"Check crowdsec.url/credentials; `sudo cscli machines list` shows registered machines, `sudo cscli lapi status` the API.")
	}
	if d.env.UID == 0 && d.env.has("cscli") {
		if out, err := d.env.run(ctx, "cscli", "bouncers", "list", "-o", "json"); err == nil {
			d.checkBouncers(out)
		}
	}
	if len(d.facts.forwarders) > 0 {
		var bc struct {
			Mode   string   `yaml:"mode"`
			Chains []string `yaml:"iptables_chains"`
			Hooks  []string `yaml:"nftables_hooks"`
		}
		// CrowdSec merges FILE.local over FILE.
		err1 := yaml.Unmarshal([]byte(d.env.read(csBouncerConf)), &bc)
		err2 := yaml.Unmarshal([]byte(d.env.read(csBouncerConf+".local")), &bc)
		if len(bc.Hooks) == 0 {
			bc.Hooks = []string{"input"} // the bouncer's built-in default
		}
		if err1 == nil && err2 == nil && bc.Mode != "" {
			switch bc.Mode {
			case "iptables", "ipset":
				if !slices.Contains(bc.Chains, "FORWARD") && !slices.Contains(bc.Chains, "DOCKER-USER") {
					d.warn("crowdsec.bouncer-forward", fmt.Sprintf("The CrowdSec firewall bouncer only blocks in %s (%s): on this %s host, banned sources still reach containers' published ports.",
						orNone(bc.Chains), csBouncerConf, strings.Join(d.facts.forwarders, "/")),
						"Add DOCKER-USER (Docker) or FORWARD (Kubernetes) under iptables_chains in "+csBouncerConf+", then restart crowdsec-firewall-bouncer.")
				}
			case "nftables":
				if !slices.Contains(bc.Hooks, "forward") {
					d.warn("crowdsec.bouncer-forward", fmt.Sprintf("The CrowdSec firewall bouncer only hooks %s (%s): on this %s host, banned sources still reach containers.",
						strings.Join(bc.Hooks, ", "), csBouncerConf, strings.Join(d.facts.forwarders, "/")),
						"Add forward under nftables_hooks in "+csBouncerConf+", then restart crowdsec-firewall-bouncer.")
				}
			}
		}
	}
}

func (d *doctor) checkBouncers(out []byte) {
	s := string(out)
	if i := strings.IndexByte(s, '['); i > 0 {
		s = s[i:]
	}
	var bs []struct {
		Name     string     `json:"name"`
		Revoked  bool       `json:"revoked"`
		LastPull *time.Time `json:"last_pull"`
	}
	if json.Unmarshal([]byte(s), &bs) != nil {
		return
	}
	var names []string
	for _, b := range bs {
		if !b.Revoked && b.LastPull != nil && d.env.Now().Sub(*b.LastPull) < 10*time.Minute {
			return
		}
		names = append(names, b.Name)
	}
	msg := "No CrowdSec bouncer is registered, so NetMore's decisions are stored but nothing blocks the sources."
	if len(names) > 0 {
		msg = fmt.Sprintf("No CrowdSec bouncer pulled decisions in the last 10 minutes (%s), so NetMore's bans are not enforced.", strings.Join(names, ", "))
	}
	d.warn("crowdsec.no-bouncer", msg, "Install and start a bouncer, e.g. crowdsec-firewall-bouncer-nftables (`sudo cscli bouncers list` shows last pulls).")
}

func (d *doctor) checkBanCommand(ctx context.Context) {
	argv := d.cfg.Ban.Command
	if len(argv) == 0 {
		return
	}
	if !d.env.has(argv[0]) {
		d.warn("ban.command-missing", fmt.Sprintf("ban.command runs %s, which is not installed (or not in NetMore's PATH): every ban fails.", argv[0]),
			"Install it, or use an absolute path in ban.command.")
		return
	}
	if filepath.Base(argv[0]) == "csf" && d.env.Systemd && !d.env.InContainer {
		var rw string
		for _, f := range d.env.glob("/etc/systemd/system/netmore.service.d/*.conf") {
			for _, line := range strings.Split(d.env.read(f), "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.TrimSpace(k) == "ReadWritePaths" {
					rw += " " + v
				}
			}
		}
		if !strings.Contains(rw, "/var/lib/csf") || !strings.Contains(rw, "/etc/csf") {
			d.warn("ban.command-sandbox", "ban.command runs csf, which writes /etc/csf and /var/lib/csf; the netmore service mounts the filesystem read-only, so csf fails.",
				"sudo systemctl edit netmore, and add:\n[Service]\nReadWritePaths=/etc/csf /var/lib/csf")
		}
	}
}
