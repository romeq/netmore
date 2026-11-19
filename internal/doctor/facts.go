package doctor

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// facts are host properties several checks share, gathered once per run.
type facts struct {
	procs map[string]bool // comm names of running processes; nil if unknown
	pid1  bool            // /proc/1 is visible

	docker, podman, kubernetes bool
	ipvs, cilium               bool
	// forwarders are runtimes that DNAT traffic to containers or pods
	// through the FORWARD path, past INPUT-only bans: "Docker",
	// "Kubernetes", "Podman". Kubernetes in IPVS mode is not one (IPVS hooks
	// after INPUT), nor is rootless Podman (ports end in a host process).
	forwarders []string
	// flushers are services that wipe fail2ban's firewall rules on reload,
	// by firewall family ("nft" or "ipt").
	flushers map[string][]string

	ufwEnabled, ufwOutDeny bool
	firewalld              bool // running
	firewalldIptables      bool // FirewallBackend=iptables
	csf, shorewall         bool
	nft, iptables          bool
	crowdsecInstalled      bool
}

func (f *facts) running(names ...string) bool {
	for _, n := range names {
		if f.procs[n] {
			return true
		}
	}
	return false
}

// procsKnown reports whether the whole process list is visible: not in a
// PID namespace without processes, and not hidden by hidepid.
func (f *facts) procsKnown() bool { return f.pid1 }

var reShellAssign = regexp.MustCompile(`(?m)^\s*([A-Z_]+)\s*=\s*"?([^"\n]*)"?\s*$`)

// shellVars reads KEY=value lines (ufw.conf, /etc/default/ufw, firewalld.conf).
func shellVars(s string) map[string]string {
	m := map[string]string{}
	for _, sm := range reShellAssign.FindAllStringSubmatch(s, -1) {
		m[sm[1]] = strings.TrimSpace(sm[2])
	}
	return m
}

func gatherFacts(_ context.Context, e *Env) *facts {
	f := &facts{procs: map[string]bool{}}
	if dirs, err := os.ReadDir(e.path("/proc")); err == nil {
		for _, d := range dirs {
			if d.Name()[0] < '0' || d.Name()[0] > '9' {
				continue
			}
			if b, err := os.ReadFile(filepath.Join(e.path("/proc"), d.Name(), "comm")); err == nil {
				f.procs[strings.TrimSpace(string(b))] = true
			}
		}
	}
	_, err := os.ReadFile(e.path("/proc/1/comm"))
	f.pid1 = err == nil
	f.docker = f.running("dockerd") || e.exists("/run/docker.sock") || e.exists("/var/run/docker.sock")
	forwarding := strings.TrimSpace(e.read("/proc/sys/net/ipv4/ip_forward")) == "1"
	f.podman = e.has("podman") && e.exists("/run/containers/storage") && forwarding
	f.kubernetes = f.running("kubelet", "k3s-server", "k3s-agent", "k3s", "rke2", "kubelite") ||
		e.exists("/var/lib/kubelet/config.yaml") || e.exists("/etc/kubernetes/kubelet.conf") ||
		e.exists("/etc/rancher/k3s") || e.exists("/etc/rancher/rke2") || e.exists("/var/snap/microk8s")
	f.ipvs = e.exists("/sys/class/net/kube-ipvs0")
	f.cilium = e.exists("/sys/class/net/cilium_host")
	if f.docker {
		f.forwarders = append(f.forwarders, "Docker")
	}
	if f.kubernetes && !f.ipvs && !f.cilium {
		f.forwarders = append(f.forwarders, "Kubernetes")
	}
	if f.podman {
		f.forwarders = append(f.forwarders, "Podman")
	}

	ufw := shellVars(e.read("/etc/ufw/ufw.conf"))
	f.ufwEnabled = strings.EqualFold(ufw["ENABLED"], "yes")
	out := strings.ToUpper(shellVars(e.read("/etc/default/ufw"))["DEFAULT_OUTPUT_POLICY"])
	f.ufwOutDeny = f.ufwEnabled && (out == "DROP" || out == "REJECT")

	f.firewalld = f.running("firewalld") || (e.Systemd && e.exists("/etc/systemd/system/multi-user.target.wants/firewalld.service"))
	f.firewalldIptables = strings.EqualFold(firewalldBackend(e.read("/etc/firewalld/firewalld.conf")), "iptables")
	f.csf = e.exists("/etc/csf/csf.conf")
	f.shorewall = e.exists("/etc/shorewall/shorewall.conf") || e.exists("/etc/shorewall6/shorewall6.conf")
	f.nft = e.has("nft")
	f.iptables = e.has("iptables")
	f.crowdsecInstalled = e.exists("/etc/crowdsec/config.yaml")

	f.flushers = map[string][]string{}
	enabled := func(unit string) bool {
		for _, t := range []string{"sysinit", "multi-user", "basic", "network-pre"} {
			if e.exists("/etc/systemd/system/" + t + ".target.wants/" + unit + ".service") {
				return true
			}
		}
		return false
	}
	if enabled("nftables") {
		switch {
		case strings.Contains(e.read("/etc/nftables.conf"), "flush ruleset"):
			f.flushers["nft"] = append(f.flushers["nft"], "nftables.service (/etc/nftables.conf starts with flush ruleset) wipes them on every reload or restart")
			f.flushers["ipt"] = append(f.flushers["ipt"], "nftables.service (/etc/nftables.conf starts with flush ruleset) wipes them on every reload or restart")
		case e.exists("/etc/sysconfig/nftables.conf"):
			f.flushers["nft"] = append(f.flushers["nft"], "nftables.service flushes the whole ruleset on reload, restart and stop")
			f.flushers["ipt"] = append(f.flushers["ipt"], "nftables.service flushes the whole ruleset on reload, restart and stop")
		}
	}
	if f.firewalld && f.firewalldIptables {
		f.flushers["ipt"] = append(f.flushers["ipt"], "firewalld (FirewallBackend=iptables) flushes iptables on every reload")
	}
	if f.csf {
		f.flushers["ipt"] = append(f.flushers["ipt"], "CSF flushes iptables on every `csf -r` and restart")
	}
	if f.shorewall {
		f.flushers["ipt"] = append(f.flushers["ipt"], "Shorewall replaces the iptables ruleset on every restart")
	}
	if (e.exists("/etc/iptables/rules.v4") && e.has("netfilter-persistent")) || (e.exists("/etc/sysconfig/iptables") && enabled("iptables")) {
		f.flushers["ipt"] = append(f.flushers["ipt"], "the saved iptables rules (netfilter-persistent / iptables-services) replace the filter table on every reload")
	}
	return f
}

// active reports whether a service is running: systemctl is-active when the
// host runs systemd, else the process list. known is false when neither
// can tell.
func (d *doctor) active(unit string, procs ...string) (running, known bool) {
	if d.env.Systemd && !d.env.InContainer {
		out, _ := d.env.run(context.Background(), "systemctl", "is-active", unit+".service")
		switch strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]) {
		case "active", "activating", "reloading", "refreshing":
			return true, true
		case "inactive", "failed", "deactivating":
			return false, true
		}
	}
	if d.facts.procsKnown() {
		return d.facts.running(procs...), true
	}
	return false, false
}

var reFirewalldBackend = regexp.MustCompile(`(?m)^\s*FirewallBackend\s*=\s*(\S+)`)

func firewalldBackend(s string) string {
	if m := reFirewalldBackend.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return "nftables"
}
