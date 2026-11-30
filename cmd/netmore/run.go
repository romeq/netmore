package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/romeq/netmore/internal/ban"
	"github.com/romeq/netmore/internal/capture"
	"github.com/romeq/netmore/internal/config"
	"github.com/romeq/netmore/internal/crowdsec"
	"github.com/romeq/netmore/internal/engine"
	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
	"github.com/romeq/netmore/internal/hostnet"
	"github.com/romeq/netmore/internal/jail"
	"github.com/romeq/netmore/internal/netgroup"
	"github.com/romeq/netmore/internal/notify"
	"github.com/romeq/netmore/internal/origin"
	"github.com/romeq/netmore/internal/packet"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sdnotify"
	"github.com/romeq/netmore/internal/sshmon"
)

func configFlag(fs *flag.FlagSet) *string {
	return fs.String("c", defaultConfig, "configuration file")
}

func loadConfig(fs *flag.FlagSet, path string) (*config.Config, error) {
	explicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "c" {
			explicit = true
		}
	})
	if path != "" {
		if err := config.LoadEnvFile(config.EnvFile(path)); err != nil {
			return nil, err
		}
	}
	return config.Load(path, explicit)
}

func newLogger(c config.Log) *slog.Logger {
	var lvl slog.Level
	_ = lvl.UnmarshalText([]byte(c.Level))
	opts := &slog.HandlerOptions{Level: lvl}
	if strings.EqualFold(c.Format, "json") {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

type prefixSet []netip.Prefix

func (p prefixSet) Contains(a netip.Addr) bool {
	a = a.Unmap()
	for _, x := range p {
		if x.Contains(a) {
			return true
		}
	}
	return false
}

// Overlapping returns an entry that overlaps n.
func (p prefixSet) Overlapping(n netip.Prefix) (netip.Prefix, bool) {
	for _, x := range p {
		if x.Overlaps(n) {
			return x, true
		}
	}
	return netip.Prefix{}, false
}

func (p prefixSet) Overlaps(n netip.Prefix) bool {
	_, ok := p.Overlapping(n)
	return ok
}

// localSet tracks this host's addresses, refreshed periodically so DHCP or
// interface changes are picked up.
type localSet struct {
	static prefixSet
	addrs  atomic.Pointer[map[netip.Addr]struct{}]
}

func (l *localSet) refresh() {
	m := map[netip.Addr]struct{}{}
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					m[ip.Unmap()] = struct{}{}
				}
			}
		}
	}
	l.addrs.Store(&m)
}

// Overlaps reports whether n holds an address of this host.
func (l *localSet) Overlaps(n netip.Prefix) bool {
	if m := l.addrs.Load(); m != nil {
		for a := range *m {
			if n.Contains(a) {
				return true
			}
		}
	}
	return l.static.Overlaps(n)
}

func (l *localSet) Contains(a netip.Addr) bool {
	a = a.Unmap()
	if m := l.addrs.Load(); m != nil {
		if _, ok := (*m)[a]; ok {
			return true
		}
	}
	return l.static.Contains(a)
}

// infraSet holds the addresses the host depends on, its gateways and DNS
// resolvers, refreshed periodically. Probes can carry any source address,
// and a ban on one of these would cut the host off.
type infraSet struct {
	addrs atomic.Pointer[map[netip.Addr]string]
}

func (s *infraSet) refresh() {
	m := map[netip.Addr]string{}
	for _, a := range hostnet.Resolvers("/") {
		m[a.Unmap()] = "DNS resolver of this host"
	}
	for _, a := range hostnet.Gateways("/") {
		m[a.Unmap()] = "gateway of this host"
	}
	s.addrs.Store(&m)
}

func (s *infraSet) Reason(a netip.Addr) string {
	if m := s.addrs.Load(); m != nil {
		return (*m)[a.Unmap()]
	}
	return ""
}

// NetReason says which address the host depends on n holds, or returns "".
func (s *infraSet) NetReason(n netip.Prefix) string {
	if m := s.addrs.Load(); m != nil {
		for a, why := range *m {
			if n.Contains(a) {
				return why + " " + a.String() + " is in it"
			}
		}
	}
	return ""
}

// netExempt says why a source's network must not be banned whole.
func netExempt(allow prefixSet, locals *localSet, infra *infraSet) func(netip.Prefix) string {
	return func(n netip.Prefix) string {
		if p, ok := allow.Overlapping(n); ok {
			return "allowlist entry " + p.String() + " overlaps it"
		}
		if locals.Overlaps(n) {
			return "an address of this host is in it"
		}
		return infra.NetReason(n)
	}
}

func localOS() string {
	if out, err := exec.Command("uname", "-sr").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	return runtime.GOOS
}

func buildRoutes(cfg *config.Config) ([]notify.Route, error) {
	min, _ := event.ParseSeverity(cfg.Notify.MinSeverity)
	var routes []notify.Route
	for i, t := range cfg.Notify.Targets {
		r, err := notify.Build(t, min, cfg.Notify.Compact)
		if err != nil {
			return nil, fmt.Errorf("notify.targets[%d]: %w", i, err)
		}
		routes = append(routes, r)
	}
	return routes, nil
}

// buildBans returns nil when no ban backend is configured.
func buildBans(cfg *config.Config) (*ban.Manager, error) {
	var backends []ban.Backend
	if cfg.Fail2ban.Enabled {
		j, err := jail.New(cfg.Fail2ban.Config)
		if err != nil {
			return nil, err
		}
		j.RefreshIgnore(context.Background())
		backends = append(backends, j)
	}
	if cfg.CrowdSec.Enabled {
		c, err := crowdsec.New(cfg.CrowdSec, version)
		if err != nil {
			return nil, err
		}
		backends = append(backends, c)
	}
	if len(cfg.Ban.Command) > 0 {
		c, err := ban.NewCommand(cfg.Ban.Command, cfg.Ban.CommandTimeout)
		if err != nil {
			return nil, err
		}
		backends = append(backends, c)
	}
	if len(backends) == 0 {
		return nil, nil
	}
	return ban.NewManager(cfg.Ban.Recheck, cfg.Ban.Duration, backends...), nil
}

func scanConfig(cfg *config.Config) scan.Config {
	return scan.Config{
		MinPorts:          cfg.Detection.MinPorts,
		MinPortsSignature: cfg.Detection.MinPortsSignature,
		SessionIdle:       cfg.Detection.SessionIdle,
		SessionMax:        cfg.Detection.SessionMax,
		DormantTTL:        cfg.Detection.SlowScanWindow,
	}
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	path := configFlag(fs)
	fs.Parse(args)
	// Before anything starts a child process that could inherit NOTIFY_SOCKET.
	sd := sdnotify.FromEnv()
	cfg, err := loadConfig(fs, *path)
	if err != nil {
		return err
	}
	log := newLogger(cfg.Log)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	allow, _ := config.ParsePrefixes(cfg.Allowlist)
	static, _ := config.ParsePrefixes(cfg.LocalAddresses)
	trusted := prefixSet(allow).Contains
	locals := &localSet{static: static}
	locals.refresh()
	group := netgroup.Grouper{Bits: cfg.IPv6Prefix, Local: locals.Overlaps}
	infra := &infraSet{}
	infra.refresh()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				infra.refresh()
			}
		}
	}()

	var store *event.Store
	if cfg.Store.Path != "" {
		if store, err = event.OpenStore(cfg.Store.Path); err != nil {
			return fmt.Errorf("event store: %w", err)
		}
		defer store.Close()
	}
	routes, err := buildRoutes(cfg)
	if err != nil {
		return err
	}
	if len(routes) == 0 {
		log.Warn("no notification targets configured; set notify.targets or NETMORE_NTFY_TOPIC to get ntfy.sh alerts")
	}
	disp := notify.NewDispatcher(routes, cfg.Notify.Cooldown, log)

	bans, err := buildBans(cfg)
	if err != nil {
		return err
	}
	if bans != nil {
		defer bans.Close()
	}
	res, err := origin.New(origin.Config{ReverseDNS: cfg.Origin.ReverseDNS, CityDB: cfg.Origin.CityDB, ASNDB: cfg.Origin.ASNDB})
	if err != nil {
		return fmt.Errorf("geoip: %w", err)
	}
	defer res.Close()

	banOn := map[event.Kind]bool{}
	for _, k := range cfg.Ban.On {
		banOn[event.Kind(k)] = true
	}
	var (
		watcher  *followup.Watcher
		indexers *followup.Indexers
		watchFn  func(netip.Addr, bool)
	)
	// The engine tells the capture loop which addresses to observe; sends
	// never block it.
	watchCh := make(chan watchCmd, 4096)
	if cfg.Followup.Enabled {
		watcher = followup.NewWatcher(followup.Config{
			Window: cfg.Followup.Window, Quiet: cfg.Followup.Quiet, Interval: cfg.Followup.UpdateInterval, StoreEvery: cfg.Followup.Interval, MaxWait: cfg.Followup.MaxWait,
			ReturnDelay: 5 * time.Second, ScanGap: cfg.Detection.SessionIdle,
			MaxWatched: cfg.Followup.MaxWatched, BruteThreshold: cfg.SSH.BruteforceThreshold,
		})
		indexers = followup.NewIndexers(cfg.Followup.Indexers.ReverseDNS, cfg.Followup.Indexers.ASN, cfg.Origin.ReverseDNS, nil)
		if cfg.Capture.Enabled {
			watchFn = func(a netip.Addr, on bool) {
				select {
				case watchCh <- watchCmd{a, on}:
				default:
					log.Warn("follow-up watch update dropped", "addr", a, "watch", on)
				}
			}
		}
	}
	eng := engine.New(engine.Options{
		Followup:         watcher,
		Failures:         followup.NewFailures(cfg.SSH.BruteforceWindow),
		Indexers:         indexers,
		Watch:            watchFn,
		Hostname:         cfg.Hostname,
		Log:              log,
		Store:            store,
		Dispatcher:       disp,
		Ban:              bans,
		Origin:           res,
		BanMin:           cfg.Severity(cfg.Ban.MinSeverity),
		BanOn:            banOn,
		RequireHandshake: cfg.Ban.RequireHandshake,
		Exempt:           infra.Reason,
		Group:            group,
		NetExempt:        netExempt(allow, locals, infra),
		Trusted:          trusted,
		IsLocal:          locals.Contains,
		NotifyLogins:     cfg.SSH.NotifyLogins,
		ScanProgress:     cfg.Notify.ScanProgress,
		BruteThreshold:   cfg.SSH.BruteforceThreshold,
	})

	// Rebuild the watches from the store before anything runs, so a restart
	// neither forgets scanners nor repeats their notifications.
	var restored []netip.Addr
	if cfg.Store.Path != "" {
		if restored, err = eng.Restore(cfg.Store.Path, time.Now().Add(-cfg.Followup.Window)); err != nil {
			log.Warn("restoring follow-up watches", "err", err)
		} else if len(restored) > 0 {
			log.Info("watching scanners from before the restart", "count", len(restored))
		}
	}

	engCtx, stopEngine := context.WithCancel(context.Background())
	dispCtx, stopDisp := context.WithCancel(context.Background())
	defer stopEngine()
	defer stopDisp()
	engDone, dispDone := make(chan struct{}), make(chan struct{})
	go func() { defer close(dispDone); disp.Run(dispCtx) }()
	go func() { defer close(engDone); eng.Run(engCtx) }()
	var workers sync.WaitGroup

	var counters capture.Counters
	var tr *scan.Tracker
	// The capture loop records its last turn; the systemd watchdog is only
	// fed while it keeps turning, so a stuck pipeline gets restarted.
	var heartbeat atomic.Int64
	heartbeat.Store(time.Now().UnixNano())
	status := "ssh only"
	if cfg.Capture.Enabled {
		ifaces := cfg.Interfaces
		if len(ifaces) == 0 {
			name, err := capture.DefaultInterface()
			if err != nil {
				return err
			}
			ifaces = []string{name}
		}
		pkts := make(chan *packet.Packet, 1<<16)
		var lives []*capture.Live
		for _, name := range ifaces {
			live, err := capture.OpenLive(capture.LiveOptions{Interface: name, Snaplen: cfg.Capture.Snaplen, Promiscuous: cfg.Capture.Promiscuous, BPF: cfg.Capture.BPF, BufferSize: cfg.Capture.BufferMB << 20})
			if err != nil {
				return fmt.Errorf("capture on %s: %w (NetMore needs root or CAP_NET_RAW+CAP_NET_ADMIN)", name, err)
			}
			lives = append(lives, live)
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer live.Close()
				if err := capture.Run(ctx, live, cfg.Capture.Snaplen, pkts, false, &counters); err != nil {
					log.Error("capture stopped", "interface", live.Name(), "err", err)
				}
			}()
			log.Info("capturing", "interface", name, "bpf", cfg.Capture.BPF)
		}
		status = "capturing on " + strings.Join(ifaces, ", ")
		sc := scanConfig(cfg)
		sc.LocalOS = localOS()
		sc.Group = group
		tr = scan.NewTracker(sc, locals.Contains, trusted, eng.Scan)
		tr.OnFollowup(eng.Followup)
		for _, a := range restored {
			tr.Watch(a)
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			tick := time.NewTicker(time.Second)
			refresh := time.NewTicker(time.Minute)
			statusLog := time.NewTicker(5 * time.Minute)
			defer tick.Stop()
			defer refresh.Stop()
			defer statusLog.Stop()
			for {
				select {
				case p := <-pkts:
					tr.Handle(p)
				case c := <-watchCh:
					if c.on {
						tr.Watch(c.addr)
					} else {
						tr.Unwatch(c.addr)
					}
				case now := <-tick.C:
					tr.Tick(now)
					heartbeat.Store(now.UnixNano())
				case <-refresh.C:
					locals.refresh()
					_ = sd.Status(fmt.Sprintf("%s: %d packets, %d sessions, %d dropped", status,
						counters.Packets.Load(), tr.Sessions(), counters.Dropped.Load()))
				case <-statusLog.C:
					var kdrop int
					for _, l := range lives {
						_, d := l.Stats()
						kdrop += d
					}
					log.Info("capture status", "packets", counters.Packets.Load(), "decoded", counters.Decoded.Load(),
						"queue_drops", counters.Dropped.Load(), "kernel_drops", kdrop, "sessions", tr.Sessions(), "flows", tr.Flows())
				case <-ctx.Done():
					tr.Flush()
					return
				}
			}
		}()
	}

	if cfg.SSH.Enabled {
		if err := startSSH(ctx, cfg, group, log, eng, &workers); err != nil {
			return err
		}
	}
	var banVia []string
	if bans != nil {
		banVia = bans.Names()
	}
	log.Info("netmore running", "version", version, "host", cfg.Hostname, "notifiers", len(routes), "ban", strings.Join(banVia, ", "))
	if err := sd.Ready(status); err != nil {
		log.Warn("systemd notification failed", "err", err)
	}
	if wd := sd.WatchdogInterval(); wd > 0 {
		log.Info("systemd watchdog enabled", "interval", wd)
		capturing := cfg.Capture.Enabled
		go sd.Watchdog(ctx, func() bool {
			return !capturing || time.Since(time.Unix(0, heartbeat.Load())) < max(wd/2, 3*time.Second)
		})
	}
	// The doctor's notifications go through the engine, which stores them;
	// it runs beside the pipeline so a slow check never delays capture.
	go runDoctor(ctx, cfg, log, eng.Notice)
	<-ctx.Done()
	log.Info("shutting down")
	_ = sd.Stopping()
	workers.Wait()
	stopEngine()
	<-engDone
	stopDisp()
	<-dispDone
	return nil
}

func startSSH(ctx context.Context, cfg *config.Config, group netgroup.Grouper, log *slog.Logger, eng *engine.Engine, wg *sync.WaitGroup) error {
	entries := make(chan sshmon.Entry, 1024)
	var files []string
	useJournal := cfg.SSH.Source == "journald"
	if cfg.SSH.Source != "journald" {
		for _, f := range cfg.SSH.Files {
			if _, err := os.Stat(f); err == nil || cfg.SSH.Source == "file" {
				files = append(files, f)
			}
		}
		if len(files) == 0 && cfg.SSH.Source == "auto" {
			if _, err := exec.LookPath(orDefault(cfg.SSH.Journalctl, "journalctl")); err == nil {
				useJournal = true
			}
		}
	}
	for _, f := range files {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sshmon.FollowFile(ctx, f, cfg.SSH.FromStart, entries); err != nil {
				log.Error("ssh log follower stopped", "file", f, "err", err)
			}
		}()
		log.Info("following ssh log", "file", f)
	}
	if useJournal {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if err := sshmon.FollowJournal(ctx, cfg.SSH.Journalctl, entries); err != nil {
					log.Error("journalctl stopped, retrying", "err", err)
				}
				sleepCtx(ctx, 5*time.Second)
			}
		}()
		log.Info("following sshd in journald")
	}
	if len(files) == 0 && !useJournal {
		log.Warn("ssh monitoring enabled but no auth log or journalctl found")
		return nil
	}
	st := sshmon.NewTracker(sshmon.Config{Threshold: cfg.SSH.BruteforceThreshold, Window: cfg.SSH.BruteforceWindow, Group: group}, eng.SSH)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case e := <-entries:
				st.Handle(e)
			case <-ctx.Done():
				return
			}
		}
	}()
	return nil
}

type watchCmd struct {
	addr netip.Addr
	on   bool
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
