package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/romeq/netmore/internal/config"
	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
	"github.com/romeq/netmore/internal/notify"
	"github.com/romeq/netmore/internal/scan"
)

func storePath(fs *flag.FlagSet, cfgPath, override string) (string, error) {
	if override != "" {
		return override, nil
	}
	cfg, err := loadConfig(fs, cfgPath)
	if err != nil {
		return "", err
	}
	return cfg.Store.Path, nil
}

// scanGap is detection.session_idle: a scan starting within it of the
// previous one's end continues that scan.
func scanGap(fs *flag.FlagSet, cfgPath string) time.Duration {
	if cfg, err := loadConfig(fs, cfgPath); err == nil {
		return cfg.Detection.SessionIdle
	}
	return config.Default().Detection.SessionIdle
}

type counter map[string]int

func (c counter) top(n int) []string {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return c[keys[i]] > c[keys[j]] || c[keys[i]] == c[keys[j]] && keys[i] < keys[j] })
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}

func cmdStats(args []string) error {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	cfgPath := configFlag(fs)
	store := fs.String("store", "", "event store path (overrides config)")
	since := fs.Duration("since", 24*time.Hour, "look back this far")
	top := fs.Int("top", 10, "rows per table")
	fs.Parse(args)
	path, err := storePath(fs, *cfgPath, *store)
	if err != nil {
		return err
	}
	kinds := counter{}
	sources := counter{}
	sourceKinds := map[string]counter{}
	techniques := counter{}
	tools := counter{}
	openPorts := counter{}
	countries := counter{}
	var logins []*event.Event
	// Events that make up scanners' timelines, for SCANNERS and SSH USERS
	// TRIED (reconstructions dropped to save memory).
	var timeline []*event.Event
	bans := 0
	first, last := time.Time{}, time.Time{}
	err = event.ReadAllRotated(path, time.Now().Add(-*since), func(e *event.Event) {
		switch e.Kind {
		case event.ScanAlert, event.ScanReport, event.SSHLogin, event.Ban, event.ScanFollowup,
			event.SSHFailures, event.ScanVerdict, event.ScanReturn, event.SSHBruteforce:
			e.Details = ""
			timeline = append(timeline, e)
		}
		if first.IsZero() || e.Time.Before(first) {
			first = e.Time
		}
		if e.Time.After(last) {
			last = e.Time
		}
		kinds[string(e.Kind)]++
		if e.Source != "" && e.Kind != event.Ban && e.Kind != event.SSHLogout {
			sources[e.Source]++
			if sourceKinds[e.Source] == nil {
				sourceKinds[e.Source] = counter{}
			}
			sourceKinds[e.Source][string(e.Kind)]++
		}
		if e.Origin != nil && e.Origin.Country != "" && e.Kind != event.ScanAlert {
			countries[e.Origin.Country]++
		}
		switch e.Kind {
		case event.ScanReport:
			if e.Scan != nil {
				tools[e.Scan.Tool]++
				for _, t := range e.Scan.TechniqueNames() {
					techniques[t]++
				}
				for _, p := range e.Scan.Exposed() {
					openPorts[strings.SplitN(p, " (", 2)[0]]++
				}
			}
		case event.SSHLogin:
			logins = append(logins, e)
		case event.Ban:
			bans++
		}
	})
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no event store at %s yet", path)
	}
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	defer w.Flush()
	fmt.Fprintf(w, "NetMore events from %s (last %s)\n", path, *since)
	if first.IsZero() {
		fmt.Fprintln(w, "no events")
		return nil
	}
	fmt.Fprintf(w, "%s -> %s\n\n", first.Local().Format("2006-01-02 15:04"), last.Local().Format("2006-01-02 15:04"))
	fmt.Fprintln(w, "EVENT KIND\tCOUNT")
	for _, k := range kinds.top(len(kinds)) {
		fmt.Fprintf(w, "%s\t%d\n", termSafe(k), kinds[k])
	}
	fmt.Fprintf(w, "\nTOP SOURCES\tEVENTS\tKINDS\n")
	for _, s := range sources.top(*top) {
		var ks []string
		for _, k := range sourceKinds[s].top(4) {
			ks = append(ks, fmt.Sprintf("%s×%d", termSafe(k), sourceKinds[s][k]))
		}
		fmt.Fprintf(w, "%s\t%d\t%s\n", termSafe(s), sources[s], strings.Join(ks, " "))
	}
	section := func(title string, c counter) {
		if len(c) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s\tCOUNT\n", title)
		for _, k := range c.top(*top) {
			fmt.Fprintf(w, "%s\t%d\n", termSafe(k), c[k])
		}
	}
	users := usersTried(timeline)
	section("SCAN TECHNIQUES", techniques)
	section("SCANNER TOOLS", tools)
	if sc := scannerCounts(timeline, scanGap(fs, *cfgPath)); len(sc) > 0 {
		fmt.Fprintf(w, "\nSCANNERS (what they did next)\tCOUNT\n")
		for _, what := range []string{followup.WhatLogin, followup.WhatCameBack, followup.WhatBlocked, followup.WhatNoReply, followup.WhatRescanned, followup.WhatLeft} {
			fmt.Fprintf(w, "%s\t%d\n", followup.Phrase(what), sc[what])
		}
		fmt.Fprintf(w, "known indexers\t%d\n", sc["indexer"])
	}
	section("OPEN PORTS SEEN BY SCANNERS", openPorts)
	section("SSH USERS TRIED", users)
	section("COUNTRIES", countries)
	if len(logins) > 0 {
		fmt.Fprintf(w, "\nSSH LOGINS\tUSER\tFROM\tSEVERITY\n")
		for _, e := range logins {
			user := ""
			if e.SSH != nil {
				user = e.SSH.Entry.User + " (" + e.SSH.Entry.Method + ")"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.Time.Local().Format("2006-01-02 15:04:05"), termSafe(user), termSafe(e.Source), e.Severity)
		}
	}
	fmt.Fprintf(w, "\nBans issued: %d\n", bans)
	return nil
}

func cmdShow(args []string) error {
	fs := flag.NewFlagSet("show", flag.ExitOnError)
	cfgPath := configFlag(fs)
	store := fs.String("store", "", "event store path (overrides config)")
	all := fs.Bool("all", false, "show every scan reconstruction, not just the latest")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: netmore show [-c config] <event-id|source-ip>")
	}
	key := fs.Arg(0)
	ip, ipErr := netip.ParseAddr(key)
	path, err := storePath(fs, *cfgPath, *store)
	if err != nil {
		return err
	}
	var matches, mine []*event.Event
	err = event.ReadAllRotated(path, time.Time{}, func(e *event.Event) {
		if e.ID == key {
			matches = append(matches, e)
		}
		if ipErr == nil && e.Source == ip.Unmap().String() {
			mine = append(mine, e)
		}
	})
	if err != nil {
		return err
	}
	if ipErr == nil {
		return printTimeline(os.Stdout, mine, ip, *all, scanGap(fs, *cfgPath))
	}
	if len(matches) == 0 {
		return fmt.Errorf("no stored event matches %s", key)
	}
	if !*all {
		matches = matches[len(matches)-1:]
	}
	for _, e := range matches {
		fmt.Printf("== %s [%s] %s\n%s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.Severity, termSafe(e.Title), termSafe(e.Summary))
		if len(e.Actions) > 0 {
			fmt.Printf("Actions: %s\n", termSafe(strings.Join(e.Actions, "; ")))
		}
		if e.Details != "" {
			fmt.Printf("\n%s\n", termSafe(e.Details))
		}
	}
	return nil
}

// termSafe replaces control characters other than newline and tab,
// bidirectional overrides and invalid UTF-8 before stored text reaches the
// terminal. The store quotes what clients sent; stores from before NetMore
// cleaned that text, or edited by whoever can write the store, could
// otherwise carry escape sequences.
func termSafe(s string) string {
	bad := func(r rune) bool {
		return r != '\n' && r != '\t' && unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
	}
	if utf8.ValidString(s) && !strings.ContainsFunc(s, bad) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if bad(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

const sampleReport = `Nmap scan report for 203.0.113.10
Host is up (0.031s latency).
Not shown: 997 closed tcp ports (reset)
PORT    STATE SERVICE REASON  VERSION
22/tcp  open  ssh     syn-ack OpenSSH 9.6p1 Ubuntu-3ubuntu13.5 (protocol 2.0)
80/tcp  open  http    syn-ack nginx 1.24.0 (Ubuntu)
443/tcp open  https   syn-ack`

// testEvent is a test notification that shows what a scan report looks like.
func testEvent(host string) *event.Event {
	now := time.Now()
	src := netip.MustParseAddr("198.51.100.23")
	return &event.Event{
		ID: "test", Time: now, Kind: event.Test, Severity: event.High, Host: host, Source: src.String(),
		Title:   "NetMore test notification from " + host,
		Summary: "If you can read this, notifications work.\nThis is what a scan reconstruction looks like:",
		Details: sampleReport,
		Origin: &event.Origin{IP: src.String(), ReverseDNS: []string{"scanner.example.net"}, City: "Amsterdam", Country: "Netherlands",
			ASN: 64500, ASOrg: "Example Hosting", Network: "198.51.100.0/24", Hops: 14},
		Ban:  &event.BanOutcome{State: event.BanDone, At: now, Backends: []event.BanBackend{{Name: "CrowdSec", Duration: 24 * time.Hour}}},
		Past: []event.Past{{Kind: event.PastScan, Count: 1, Tools: []string{"nmap"}}, {Kind: event.PastSSHFailure, Count: 3}},
		Scan: &scan.Report{
			Final: true, Source: src, Start: now.Add(-18 * time.Second), End: now, Tool: "nmap", Probes: 1070, PortsProbed: 1000,
			Techniques: []scan.TechniqueSummary{{Name: "TCP SYN scan", Flag: "-sS", Ports: 1000}}, VersionScan: true,
			Command: "nmap -sS -sV 203.0.113.10",
			Targets: []scan.TargetReport{{
				Address: netip.MustParseAddr("203.0.113.10"), HostUp: true, States: map[string]int{"open": 3, "closed": 997},
				Ports: []scan.PortResult{
					{Port: 22, Proto: "tcp", State: "open", Service: "ssh", Version: "OpenSSH 9.6p1 Ubuntu-3ubuntu13.5 (protocol 2.0)"},
					{Port: 80, Proto: "tcp", State: "open", Service: "http", Version: "nginx 1.24.0 (Ubuntu)"},
					{Port: 443, Proto: "tcp", State: "open", Service: "https"},
				},
			}},
		},
	}
}

func cmdTestNotify(args []string) error {
	fs := flag.NewFlagSet("test-notify", flag.ExitOnError)
	cfgPath := configFlag(fs)
	fs.Parse(args)
	cfg, err := loadConfig(fs, *cfgPath)
	if err != nil {
		return err
	}
	routes, err := buildRoutes(cfg)
	if err != nil {
		return err
	}
	if len(routes) == 0 {
		return errors.New("no notification targets configured (notify.targets or NETMORE_NTFY_TOPIC)")
	}
	d := notify.NewDispatcher(routes, 0, newLogger(cfg.Log))
	ev := testEvent(cfg.Hostname)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	failed := 0
	for name, err := range d.SendNow(ctx, ev) {
		if err != nil {
			failed++
			fmt.Printf("%-16s FAILED: %v\n", name, err)
		} else {
			fmt.Printf("%-16s ok\n", name)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d notifier(s) failed", failed)
	}
	return nil
}

func cmdCheckConfig(args []string) error {
	fs := flag.NewFlagSet("check-config", flag.ExitOnError)
	cfgPath := configFlag(fs)
	fs.Parse(args)
	cfg, err := loadConfig(fs, *cfgPath)
	if err != nil {
		return err
	}
	ifaces := strings.Join(cfg.Interfaces, ",")
	if ifaces == "" {
		ifaces = "(auto)"
	}
	fmt.Printf("config ok\n  host: %s\n  capture: %v on %s, bpf %q\n  ssh: %v (%s)\n  store: %s\n  notifiers: %d (min severity %s)\n  fail2ban: %v (mode %s, jail %s)\n  crowdsec: %v (%s)\n  ban command: %s\n  bans on: %s at %s or above\n",
		cfg.Hostname, cfg.Capture.Enabled, ifaces, cfg.Capture.BPF, cfg.SSH.Enabled, cfg.SSH.Source, cfg.Store.Path,
		len(cfg.Notify.Targets), cfg.Notify.MinSeverity, cfg.Fail2ban.Enabled, cfg.Fail2ban.Mode, cfg.Fail2ban.Jail,
		cfg.CrowdSec.Enabled, cfg.CrowdSec.URL, orDefault(strings.Join(cfg.Ban.Command, " "), "(none)"),
		strings.Join(cfg.Ban.On, ", "), cfg.Ban.MinSeverity)
	return nil
}
