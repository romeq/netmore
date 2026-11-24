package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/romeq/netmore/internal/ban"
	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
	"github.com/romeq/netmore/internal/notify"
	"github.com/romeq/netmore/internal/origin"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

type Options struct {
	Hostname       string
	Log            *slog.Logger
	Store          *event.Store
	Dispatcher     *notify.Dispatcher
	Ban            *ban.Manager
	Origin         *origin.Resolver
	BanMin         event.Severity
	BanOn          map[event.Kind]bool
	Trusted        func(netip.Addr) bool
	IsLocal        func(netip.Addr) bool
	NotifyLogins   bool
	ScanProgress   bool
	BruteThreshold int

	// Followup watches scanners after their scan; nil disables it.
	Followup *followup.Watcher
	// Failures rolls up failed SSH logins from addresses not watched.
	Failures *followup.Failures
	Indexers *followup.Indexers
	// Watch tells the packet tracker to start (on) or stop observing an
	// address. It must not block.
	Watch func(addr netip.Addr, on bool)
	// TickEvery is how often follow-up timers are checked (default 5s).
	TickEvery time.Duration
}

type history struct {
	scanAt    time.Time
	scanTitle string
	failures  int
	bannedAt  time.Time
	seen      time.Time
}

// Engine is the single place where detections become events: it correlates
// SSH activity with earlier scans, bans, enriches the origin, stores, and
// notifies. All state is owned by the Run goroutine.
type Engine struct {
	opt         Options
	in          chan func(context.Context)
	hist        map[netip.Addr]*history
	seq         atomic.Uint64
	handled     int
	dropped     atomic.Int64
	lastDropLog time.Time
}

func New(opt Options) *Engine {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Trusted == nil {
		opt.Trusted = func(netip.Addr) bool { return false }
	}
	if opt.IsLocal == nil {
		opt.IsLocal = func(netip.Addr) bool { return false }
	}
	if opt.TickEvery <= 0 {
		opt.TickEvery = 5 * time.Second
	}
	return &Engine{opt: opt, in: make(chan func(context.Context), 1024), hist: map[netip.Addr]*history{}}
}

func (e *Engine) Scan(r *scan.Report) { e.in <- func(ctx context.Context) { e.handleScan(ctx, r) } }

// Notice stores and notifies an event that is not about a source, such as a
// setup warning.
func (e *Engine) Notice(ev *event.Event) { e.in <- func(context.Context) { e.publish(ev, true) } }
func (e *Engine) SSH(f sshmon.Finding)   { e.in <- func(ctx context.Context) { e.handleSSH(ctx, f) } }

func (e *Engine) Run(ctx context.Context) {
	tick := time.NewTicker(e.opt.TickEvery)
	defer tick.Stop()
	for {
		select {
		case fn := <-e.in:
			fn(ctx)
			e.gc()
		case now := <-tick.C:
			e.tick(ctx, now)
		case <-ctx.Done():
			for {
				select {
				case fn := <-e.in:
					fn(context.Background())
				default:
					e.drain()
					return
				}
			}
		}
	}
}

func (e *Engine) gc() {
	if e.handled++; e.handled%256 != 0 {
		return
	}
	for ip, h := range e.hist {
		if time.Since(h.seen) > 24*time.Hour {
			delete(e.hist, ip)
		}
	}
	// Spoofed scanners can each leave an entry; past the cap, forget the
	// quiet ones first, then any (map order).
	if len(e.hist) <= maxHistory {
		return
	}
	for ip, h := range e.hist {
		if time.Since(h.seen) > time.Hour {
			delete(e.hist, ip)
		}
	}
	for ip := range e.hist {
		if len(e.hist) <= maxHistory*9/10 {
			break
		}
		delete(e.hist, ip)
	}
}

// maxHistory bounds the sources the engine remembers scans and bans of.
const maxHistory = 100000

func (e *Engine) history(ip netip.Addr) *history {
	h := e.hist[ip]
	if h == nil {
		h = &history{}
		e.hist[ip] = h
	}
	h.seen = time.Now()
	return h
}

func (e *Engine) id(prefix string) string {
	return prefix + "-" + strconv.FormatInt(time.Now().UnixNano(), 36) + strconv.FormatUint(e.seq.Add(1), 36)
}

func ScanSeverity(r *scan.Report) event.Severity {
	switch {
	case r.OSDetection != nil || r.VersionScan || len(r.ScriptProbes) > 0:
		return event.High
	case len(r.Techniques) > 0:
		return event.Medium
	}
	return event.Low
}

func scanHeadline(r *scan.Report) string {
	names := r.TechniqueNames()
	if len(names) == 0 {
		return "probing"
	}
	if len(names) > 3 {
		names = append(names[:3], fmt.Sprintf("+%d more", len(names)-3))
	}
	return strings.Join(names, ", ")
}

// ScanEvent builds the event for a scan report; exported for offline use.
func ScanEvent(r *scan.Report, host string) *event.Event {
	kind := event.ScanReport
	title := fmt.Sprintf("Scan from %s: %s", r.Source, scanHeadline(r))
	if !r.Final {
		kind = event.ScanAlert
		title = fmt.Sprintf("Scan in progress from %s: %s", r.Source, scanHeadline(r))
	} else if open := r.Count("open"); r.PortsProbed > 0 {
		title += fmt.Sprintf(" (%d open of %d probed)", open, r.PortsProbed)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Tool: %s\n", r.Tool)
	fmt.Fprintf(&b, "Equivalent command: %s\n", r.Command)
	fmt.Fprintf(&b, "Probes: %d packets, %d ports, %s\n", r.Probes, r.PortsProbed, r.End.Sub(r.Start).Round(10*time.Millisecond))
	if ex := r.Exposed(); len(ex) > 0 {
		if len(ex) > 8 {
			ex = append(ex[:8], fmt.Sprintf("+%d more", len(ex)-8))
		}
		fmt.Fprintf(&b, "Scanner saw open: %s\n", strings.Join(ex, ", "))
	}
	var counts []string
	for _, st := range []string{"open", "closed", "filtered", "open|filtered", "unfiltered"} {
		if n := r.Count(st); n > 0 {
			counts = append(counts, fmt.Sprintf("%s %d", st, n))
		}
	}
	if len(counts) > 0 {
		fmt.Fprintf(&b, "Port states: %s\n", strings.Join(counts, ", "))
	}
	if o := r.OSDetection; o != nil {
		fmt.Fprintf(&b, "OS detection: %d/%d probes answered\n", len(o.Answered), len(o.Sent))
	}
	if len(r.Decoys) > 0 {
		var d []string
		for _, a := range r.Decoys {
			d = append(d, a.String())
		}
		fmt.Fprintf(&b, "Possible decoys: %s\n", strings.Join(d, ", "))
	}
	stored := *r
	stored.Output = ""
	return &event.Event{
		Time:     r.End,
		Kind:     kind,
		Severity: ScanSeverity(r),
		Host:     host,
		Source:   r.Source.String(),
		Title:    title,
		Summary:  strings.TrimRight(b.String(), "\n"),
		Details:  r.Output,
		Scan:     &stored,
	}
}

func (e *Engine) handleScan(ctx context.Context, r *scan.Report) {
	ev := ScanEvent(r, e.opt.Hostname)
	ev.ID = r.ID
	if !r.Final {
		ev.ID += "-alert"
	}
	h := e.history(r.Source)
	h.scanAt = r.End
	h.scanTitle = ev.Title
	o := e.lookup(ctx, r.Source)
	o.Hops = r.Path.Hops
	o.OSGuess = r.Path.OSGuess
	if r.Path.Hops == 0 && r.Path.ObservedTTL > 0 {
		o.MAC = r.SourceMAC
	}
	e.watchScan(ctx, r, ev, &o)
	ev.Origin = &o
	ev.Summary = "Source: " + o.String() + "\n" + ev.Summary
	e.ban(ctx, ev, r.Source, h)
	notifyIt := r.Final || e.opt.ScanProgress
	e.publish(ev, notifyIt)
}

func (e *Engine) lookup(ctx context.Context, ip netip.Addr) event.Origin {
	if e.opt.Origin == nil {
		return event.Origin{IP: ip.String()}
	}
	return e.opt.Origin.Lookup(ctx, ip)
}

func (e *Engine) ban(ctx context.Context, ev *event.Event, ip netip.Addr, h *history) {
	if e.opt.Ban == nil || !ip.IsValid() || !e.opt.BanOn[ev.Kind] || ev.Severity < e.opt.BanMin {
		return
	}
	if e.opt.Trusted(ip) || e.opt.IsLocal(ip) || ip.IsLoopback() {
		ev.Actions = append(ev.Actions, "not banned: trusted or local address")
		return
	}
	// Probes can be spoofed from these; a ban on 0.0.0.0 would block DHCP.
	if ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		ev.Actions = append(ev.Actions, "not banned: not a host address")
		return
	}
	if !h.bannedAt.IsZero() && time.Since(h.bannedAt) < time.Hour {
		ev.Actions = append(ev.Actions, "already banned "+h.bannedAt.Format("15:04:05"))
		return
	}
	results, skipped := e.opt.Ban.Ban(ctx, ip, string(ev.Kind), ev.Title)
	if skipped {
		return
	}
	var done []string
	for _, r := range results {
		if errors.Is(r.Err, ban.ErrIgnored) {
			ev.Actions = append(ev.Actions, "not banned: "+r.Err.Error())
			continue
		}
		if r.Err != nil {
			e.opt.Log.Error("ban failed", "ip", ip, "via", r.Backend, "err", r.Err)
			ev.Actions = append(ev.Actions, "ban failed ("+r.Backend+"): "+r.Err.Error())
			continue
		}
		done = append(done, r.Backend)
	}
	if len(done) == 0 {
		return
	}
	h.bannedAt = time.Now()
	via := strings.Join(done, ", ")
	ev.Actions = append(ev.Actions, "banned via "+via)
	if e.opt.Followup != nil {
		e.opt.Followup.Banned(ip, h.bannedAt)
		e.opt.Followup.Add(ip, followup.BanEntry(h.bannedAt, "banned via "+via+" ("+string(ev.Kind)+")"))
	}
	e.publish(&event.Event{
		ID: e.id("ban"), Time: time.Now(), Kind: event.Ban, Severity: ev.Severity, Host: e.opt.Hostname,
		Source: ip.String(), Title: "Banned " + ip.String(),
		Summary: "Triggered by: " + ev.Title + "\nVia: " + via + " (" + string(ev.Kind) + ")", Origin: ev.Origin,
	}, false)
}

func (e *Engine) publish(ev *event.Event, notifyIt bool) {
	if ev.ID == "" {
		ev.ID = e.id(string(ev.Kind))
	}
	if notifyIt && e.opt.Dispatcher != nil && e.silenced(ev) {
		notifyIt = false
		ev.Actions = append(ev.Actions, "not notified: in allowlist")
	}
	if e.opt.Store != nil {
		if err := e.opt.Store.Append(ev); err != nil {
			e.opt.Log.Error("store event", "err", err)
		}
	}
	lvl := slog.LevelInfo
	if ev.Severity < event.Medium {
		lvl = slog.LevelDebug
	}
	e.opt.Log.Log(context.Background(), lvl, ev.Title, "kind", ev.Kind, "severity", ev.Severity, "source", ev.Source, "actions", strings.Join(ev.Actions, "; "))
	if notifyIt && e.opt.Dispatcher != nil {
		e.opt.Dispatcher.Submit(ev)
	}
}

// silenced reports whether ev comes from the allowlist. A login or a critical
// event is never silenced: a trusted network can still hold a compromised
// host. Ban backends' own exemptions (ignoreip, CrowdSec whitelists) stop
// bans only, since stock configs exempt whole private ranges.
func (e *Engine) silenced(ev *event.Event) bool {
	if ev.Kind == event.SSHLogin || ev.Severity >= event.Critical {
		return false
	}
	ip, err := netip.ParseAddr(ev.Source)
	return err == nil && e.opt.Trusted(ip)
}

func (e *Engine) handleSSH(ctx context.Context, f sshmon.Finding) {
	if f.Kind == sshmon.FindFailure {
		e.handleFailure(f)
		return
	}
	en := f.Entry
	ip := en.Addr
	src := en.Remote
	var h *history
	if ip.IsValid() {
		src = ip.String()
		h = e.history(ip)
	} else {
		h = &history{}
	}
	ev := &event.Event{Time: en.Time, Host: e.opt.Hostname, Source: src, SSH: &f}
	var b strings.Builder
	notifyIt := true
	switch f.Kind {
	case sshmon.FindLogin:
		ev.Kind, ev.Severity = event.SSHLogin, event.Medium
		ev.Title = fmt.Sprintf("SSH login: %s from %s (%s)", en.User, src, en.Method)
		if en.User == "root" {
			ev.Severity = event.High
		}
		fmt.Fprintf(&b, "User: %s\nMethod: %s\n", en.User, en.Method)
		if en.Key != "" {
			fmt.Fprintf(&b, "Key: %s\n", en.Key)
		}
		threshold := max(e.opt.BruteThreshold, 1)
		if f.PriorFailures >= threshold || h.failures >= threshold {
			ev.Severity = event.Critical
			ev.Title = "Possible successful brute force: " + ev.Title
			fmt.Fprintf(&b, "Preceded by %d failed attempts from the same address\n", max(f.PriorFailures, h.failures))
		}
		if !h.scanAt.IsZero() && time.Since(h.scanAt) < 24*time.Hour {
			ev.Severity = event.Critical
			fmt.Fprintf(&b, "This address scanned the host at %s: %s\n", h.scanAt.Format("2006-01-02 15:04"), h.scanTitle)
		}
		notifyIt = e.opt.NotifyLogins
		if e.opt.Followup != nil && ip.IsValid() {
			e.opt.Followup.Add(ip, followup.LoginEntry(f, ev.Severity))
		}
	case sshmon.FindBruteforce:
		ev.Kind, ev.Severity = event.SSHBruteforce, event.High
		h.failures = max(h.failures, f.Failures)
		ev.Title = fmt.Sprintf("SSH brute force from %s: %d failures since %s", src, f.Failures, f.Since.Format("15:04:05"))
		fmt.Fprintf(&b, "Users tried: %s\n", strings.Join(f.TopUsers(10), ", "))
		if !h.scanAt.IsZero() && time.Since(h.scanAt) < 24*time.Hour {
			fmt.Fprintf(&b, "This address scanned the host at %s\n", h.scanAt.Format("2006-01-02 15:04"))
		}
	case sshmon.FindProbe:
		ev.Kind, ev.Severity = event.SSHProbe, event.Low
		ev.Title = fmt.Sprintf("SSH probe from %s: %s", src, strings.ReplaceAll(string(en.Type), "_", " "))
		if en.Detail != "" {
			fmt.Fprintf(&b, "Detail: %s\n", en.Detail)
		}
		if f.Nmap {
			ev.Severity = event.Medium
			b.WriteString("Client identified itself as Nmap\n")
		}
		if !h.scanAt.IsZero() && time.Since(h.scanAt) < time.Hour {
			ev.Severity = max(ev.Severity, event.Medium)
			fmt.Fprintf(&b, "Part of a scan seen at %s\n", h.scanAt.Format("15:04:05"))
		}
	case sshmon.FindLogout:
		ev.Kind, ev.Severity = event.SSHLogout, event.Info
		ev.Title = fmt.Sprintf("SSH logout: %s from %s", en.User, src)
		notifyIt = false
	default:
		return
	}
	if ip.IsValid() && (ev.Severity >= event.Medium || ev.Kind == event.SSHLogin) {
		o := e.lookup(ctx, ip)
		ev.Origin = &o
		ev.Summary = "Source: " + o.String() + "\n"
	} else {
		ev.Summary = "Source: " + src + "\n"
	}
	ev.Summary += strings.TrimRight(b.String(), "\n")
	if ip.IsValid() && f.Kind != sshmon.FindLogin {
		e.ban(ctx, ev, ip, h)
	}
	e.publish(ev, notifyIt)
}
