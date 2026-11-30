package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/romeq/netmore/internal/ban"
	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
	"github.com/romeq/netmore/internal/netgroup"
	"github.com/romeq/netmore/internal/notify"
	"github.com/romeq/netmore/internal/origin"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

type Options struct {
	Hostname   string
	Log        *slog.Logger
	Store      *event.Store
	Dispatcher *notify.Dispatcher
	Ban        *ban.Manager
	Origin     *origin.Resolver
	BanMin     event.Severity
	BanOn      map[event.Kind]bool
	// RequireHandshake bans a source only when it completed a TCP handshake
	// with this host, which a forged address cannot. sshd logs only such
	// connections, so its findings always qualify.
	RequireHandshake bool
	// Exempt says why an address must never be banned, such as this host's
	// gateway or DNS resolver, or returns "".
	Exempt func(netip.Addr) string
	// Group decides which addresses are one source (an IPv6 /64): their
	// scans and failures are remembered together and their network is
	// banned with the address. The zero value keeps addresses apart.
	Group netgroup.Grouper
	// NetExempt says why a network must not be banned whole, such as an
	// allowlisted address in it, or returns "".
	NetExempt      func(netip.Prefix) string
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

// history is what the engine remembers of a source: an address, or the
// addresses of one network (see Options.Group).
type history struct {
	scanAt    time.Time
	scanTitle string
	scanSrc   netip.Addr
	failures  int
	bannedAt  time.Time
	bannedIP  netip.Addr
	seen      time.Time
	// lastBan and netBan, the latest one that covered a network, are only
	// reported; whether to ban again is decided by bannedAt.
	lastBan *issued
	netBan  *issued
	// banning is the source's ban that has not finished yet.
	banning *pendingBan
}

// Engine is the single place where detections become events: it correlates
// SSH activity with earlier scans, bans, enriches the origin, stores, and
// notifies. All state is owned by the Run goroutine.
type Engine struct {
	opt          Options
	in           chan func(context.Context)
	hist         map[netip.Addr]*history
	seq          atomic.Uint64
	handled      int
	dropped      atomic.Int64
	droppedScans atomic.Int64
	lastDropLog  time.Time

	// Bans run on their own goroutine: a slow backend must not hold up
	// detection. Each waits in waiting, oldest first, until its result or
	// its deadline publishes the event that caused it.
	bans    chan *pendingBan
	results chan func()
	waiting []*pendingBan
	pending int // bans queued or running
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
	if opt.Exempt == nil {
		opt.Exempt = func(netip.Addr) string { return "" }
	}
	if opt.NetExempt == nil {
		opt.NetExempt = func(netip.Prefix) string { return "" }
	}
	return &Engine{opt: opt, in: make(chan func(context.Context), 1024), hist: map[netip.Addr]*history{},
		bans: make(chan *pendingBan, maxPendingBans), results: make(chan func(), maxPendingBans)}
}

// Scan hands over a scan report. It never blocks, since the packet tracker
// calls it from the capture loop: when the engine is behind, the report is
// dropped and counted.
func (e *Engine) Scan(r *scan.Report) {
	select {
	case e.in <- func(ctx context.Context) { e.handleScan(ctx, r) }:
	default:
		e.droppedScans.Add(1)
	}
}

// Notice stores and notifies an event that is not about a source, such as a
// setup warning.
func (e *Engine) Notice(ev *event.Event) { e.in <- func(context.Context) { e.publish(ev, true) } }
func (e *Engine) SSH(f sshmon.Finding)   { e.in <- func(ctx context.Context) { e.handleSSH(ctx, f) } }

func (e *Engine) Run(ctx context.Context) {
	tick := time.NewTicker(e.opt.TickEvery)
	defer tick.Stop()
	held := time.NewTicker(min(e.opt.TickEvery, time.Second))
	defer held.Stop()
	banCtx, stopBans := context.WithCancel(context.Background())
	defer stopBans()
	if e.opt.Ban != nil {
		go e.banWorker(banCtx)
	}
	for {
		select {
		case fn := <-e.in:
			fn(ctx)
			e.gc()
		case done := <-e.results:
			done()
		case now := <-held.C:
			e.releaseDue(now)
		case now := <-tick.C:
			e.tick(ctx, now)
		case <-ctx.Done():
			e.shutdown(stopBans)
			return
		}
	}
}

// shutdown handles what is queued and waits a while for running bans, so
// their events are stored with the outcome, then stores what is pending.
func (e *Engine) shutdown(stopBans context.CancelFunc) {
	bg := context.Background()
	wait := time.NewTimer(banStopWait)
	defer wait.Stop()
	for {
		select {
		case fn := <-e.in:
			fn(bg)
			continue
		case done := <-e.results:
			done()
			continue
		default:
		}
		if e.pending == 0 {
			break
		}
		select {
		case fn := <-e.in:
			fn(bg)
		case done := <-e.results:
			done()
		case <-wait.C:
			stopBans()
			e.releaseDue(time.Now().Add(banWait))
			e.pending = 0
		}
	}
	e.drain()
}

func (e *Engine) gc() {
	if e.handled++; e.handled%256 != 0 {
		return
	}
	for ip, h := range e.hist {
		if time.Since(h.seen) > 24*time.Hour && h.banning == nil {
			delete(e.hist, ip)
		}
	}
	// Spoofed scanners can each leave an entry; past the cap, forget the
	// quiet ones first, then any (map order).
	if len(e.hist) <= maxHistory {
		return
	}
	for ip, h := range e.hist {
		if time.Since(h.seen) > time.Hour && h.banning == nil {
			delete(e.hist, ip)
		}
	}
	for ip, h := range e.hist {
		if len(e.hist) <= maxHistory*9/10 {
			break
		}
		if h.banning == nil {
			delete(e.hist, ip)
		}
	}
}

// maxHistory bounds the sources the engine remembers scans and bans of.
const maxHistory = 100000

func (e *Engine) history(ip netip.Addr) *history {
	k := e.opt.Group.Key(ip)
	h := e.hist[k]
	if h == nil {
		h = &history{}
		e.hist[k] = h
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
	title := fmt.Sprintf("Scan from %s: %s", r.From(), scanHeadline(r))
	if !r.Final {
		kind = event.ScanAlert
		title = fmt.Sprintf("Scan in progress from %s: %s", r.From(), scanHeadline(r))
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
	h.scanSrc = r.Source
	o := e.lookup(ctx, r.Source)
	o.Hops = r.Path.Hops
	o.OSGuess = r.Path.OSGuess
	if r.Path.Hops == 0 && r.Path.ObservedTTL > 0 {
		o.MAC = r.SourceMAC
	}
	e.watchScan(ctx, r, ev, &o)
	ev.Origin = &o
	if e.opt.Followup != nil {
		ev.Past = e.opt.Followup.PastBeforeScan(r.Source)
	}
	ev.Summary = "Source: " + o.String() + "\n" + ev.Summary
	e.banThenPublish(ev, r.Source, h, r.Handshake, r.Final || e.opt.ScanProgress)
}

func (e *Engine) lookup(ctx context.Context, ip netip.Addr) event.Origin {
	if e.opt.Origin == nil {
		return event.Origin{IP: ip.String()}
	}
	return e.opt.Origin.Lookup(ctx, ip)
}

const (
	// maxPendingBans bounds the bans queued for the backends; past it an
	// event's source is not banned.
	maxPendingBans = 256
	// banStopWait is how long a clean stop waits for running bans.
	banStopWait = 10 * time.Second
)

// banWait is how long an event waits for its ban's outcome before it is
// published with the ban still pending; tests shorten it.
var banWait = 5 * time.Second

// pendingBan is a ban queued for the backends and the event that caused it.
type pendingBan struct {
	ip        netip.Addr
	net       netip.Prefix // banned along with ip when valid
	h         *history
	ev        *event.Event
	notify    bool
	deadline  time.Time
	published bool
}

func (e *Engine) banWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-e.bans:
			results, skipped := e.opt.Ban.Ban(ctx, b.ip, b.net, string(b.ev.Kind), b.ev.Title)
			e.results <- func() { e.banned(b, results, skipped) }
		}
	}
}

func (e *Engine) wantsBan(ev *event.Event) bool {
	return e.opt.Ban != nil && e.opt.BanOn[ev.Kind] && ev.Severity >= e.opt.BanMin
}

// notBanned says why ip is not banned, or returns "". verified is whether
// the address is proven: it completed a TCP handshake with this host.
func (e *Engine) notBanned(ip netip.Addr, verified bool) string {
	switch {
	case e.opt.Trusted(ip) || e.opt.IsLocal(ip) || ip.IsLoopback():
		return "trusted or local address"
	// Probes can be spoofed from these; a ban on 0.0.0.0 would block DHCP.
	case ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return "not a host address"
	}
	if why := e.opt.Exempt(ip.Unmap()); why != "" {
		return why
	}
	if e.opt.RequireHandshake && !verified {
		return "no TCP handshake, so the source address may be forged"
	}
	return ""
}

// banThenPublish bans ev's source when the config says so and publishes ev
// once the ban finished, or after banWait with the ban still pending.
func (e *Engine) banThenPublish(ev *event.Event, ip netip.Addr, h *history, verified, notifyIt bool) {
	if !ip.IsValid() {
		e.publish(ev, notifyIt)
		return
	}
	began := ev.Began()
	prior := h.prior(ip, began)
	ev.Ban = standing(prior, began, "")
	// A scan that saw open ports is sent: the ban does not block.
	if notifyIt && ev.Scan != nil && ev.Scan.Count("open") == 0 && prior != nil && !prior.During && prior.InForce(began) {
		notifyIt = false
		ev.Actions = append(ev.Actions, "not notified: already banned before this scan")
	}
	if !e.wantsBan(ev) {
		e.publish(ev, notifyIt)
		return
	}
	why := e.notBanned(ip, verified)
	switch {
	case why != "":
		ev.Actions = append(ev.Actions, "not banned: "+why)
		ev.Ban = standing(prior, began, why)
	case h.banning != nil && h.banning.ip == ip:
		ev.Actions = append(ev.Actions, "ban pending")
		ev.Ban = &event.BanOutcome{State: event.BanPending, Prior: prior}
	case !h.bannedAt.IsZero() && time.Since(h.bannedAt) < time.Hour && h.bannedIP == ip:
		ev.Actions = append(ev.Actions, "already banned "+h.bannedAt.Format("15:04:05"))
	case e.pending >= maxPendingBans:
		ev.Actions = append(ev.Actions, "not banned: too many bans pending")
		ev.Ban = standing(prior, began, "too many bans pending")
		e.opt.Log.Warn("ban queue full", "ip", ip)
	default:
		out := &event.BanOutcome{State: event.BanPending, Prior: prior}
		ev.Ban = out
		b := &pendingBan{ip: ip, h: h, ev: ev, notify: notifyIt, deadline: time.Now().Add(banWait)}
		if net := e.opt.Group.Of(ip); netgroup.Wide(net) {
			if why := e.opt.NetExempt(net); why != "" {
				ev.Actions = append(ev.Actions, "not banning "+net.String()+": "+why)
				out.NetReason = net.String() + ": " + why
			} else {
				b.net = net
			}
		}
		h.banning = b
		e.pending++
		e.waiting = append(e.waiting, b)
		e.bans <- b
		return
	}
	e.publish(ev, notifyIt)
}

// releaseDue publishes the events whose ban is still running at now.
func (e *Engine) releaseDue(now time.Time) {
	n := 0
	for n < len(e.waiting) && !e.waiting[n].deadline.After(now) {
		b := e.waiting[n]
		b.published = true
		b.ev.Actions = append(b.ev.Actions, "ban pending")
		e.publish(b.ev, b.notify)
		n++
	}
	e.waiting = e.waiting[n:]
}

// banned records a finished ban. The causing event carries its outcome
// unless it went out while the ban was pending.
func (e *Engine) banned(b *pendingBan, results []ban.Result, skipped bool) {
	e.pending = max(e.pending-1, 0)
	if b.h.banning == b {
		b.h.banning = nil
	}
	if i := slices.Index(e.waiting, b); i >= 0 {
		e.waiting = slices.Delete(e.waiting, i, i+1)
	}
	ev, ip, h := b.ev, b.ip, b.h
	// ev may be with the notifiers already; only a new outcome is written.
	out := &event.BanOutcome{Prior: ev.Ban.Prior, NetReason: ev.Ban.NetReason}
	out.State, out.Backends = outcomeOf(results)
	var acts, done []string
	var net netip.Prefix
	for _, r := range results {
		switch {
		case errors.Is(r.Err, ban.ErrIgnored):
			acts = append(acts, "not banned: "+r.Err.Error())
		case errors.Is(r.Err, ban.ErrAddressOnly):
			done = append(done, r.Backend)
			acts = append(acts, r.Backend+" "+r.Err.Error())
		case r.Err != nil:
			e.opt.Log.Error("ban failed", "ip", ip, "via", r.Backend, "err", r.Err)
			acts = append(acts, "ban failed ("+r.Backend+"): "+r.Err.Error())
		default:
			done = append(done, r.Backend)
			if r.NetBanned() {
				net = r.Net
			}
		}
	}
	if !skipped && len(done) > 0 {
		h.bannedAt, h.bannedIP = time.Now(), ip
		out.At = h.bannedAt
		h.remember(h.bannedAt, ip, out.Backends)
		via := strings.Join(done, ", ")
		what := ip.String()
		if net.IsValid() {
			what += " and " + net.String()
			acts = append(acts, "banned with "+net.String()+" via "+via)
		} else {
			acts = append(acts, "banned via "+via)
		}
		if e.opt.Followup != nil {
			e.opt.Followup.Banned(ip, h.bannedAt)
			e.opt.Followup.Add(ip, followup.BanEntry(h.bannedAt, "banned via "+via+" ("+string(ev.Kind)+")"))
		}
		e.publish(&event.Event{
			ID: e.id("ban"), Time: time.Now(), Kind: event.Ban, Severity: ev.Severity, Host: e.opt.Hostname,
			Source: ip.String(), Title: "Banned " + what,
			Summary: "Triggered by: " + ev.Title + "\nVia: " + via + " (" + string(ev.Kind) + ")", Origin: ev.Origin,
			Ban: out,
		}, false)
	}
	if b.published {
		return
	}
	if skipped {
		ev.Ban = standing(h.prior(ip, ev.Began()), ev.Began(), "")
	} else {
		ev.Actions = append(ev.Actions, acts...)
		ev.Ban = out
	}
	e.publish(ev, b.notify)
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

// scannedFrom names who in h scanned the host, as seen from ip.
func scannedFrom(h *history, ip netip.Addr) string {
	if !h.scanSrc.IsValid() || h.scanSrc == ip {
		return "This address"
	}
	return h.scanSrc.String() + ", in the same network,"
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
	if ip.IsValid() && f.Kind != sshmon.FindLogout {
		if e.opt.Followup != nil {
			ev.Past = e.opt.Followup.Past(ip, ev.Began())
		}
		if !h.scanAt.IsZero() && time.Since(h.scanAt) < 24*time.Hour {
			ev.Scanned = &event.ScanSeen{At: h.scanAt, Source: h.scanSrc.String()}
		}
	}
	var b strings.Builder
	notifyIt := true
	switch f.Kind {
	case sshmon.FindLogin:
		ev.Kind, ev.Severity = event.SSHLogin, event.Low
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
			from := "the same address"
			if f.Net != "" {
				from = "its network " + f.Net
			}
			fmt.Fprintf(&b, "Preceded by %d failed attempts from %s\n", max(f.PriorFailures, h.failures), from)
		}
		if !h.scanAt.IsZero() && time.Since(h.scanAt) < 24*time.Hour {
			ev.Severity = event.Critical
			fmt.Fprintf(&b, "%s scanned the host at %s: %s\n", scannedFrom(h, ip), h.scanAt.Format("2006-01-02 15:04"), h.scanTitle)
		}
		if e.opt.Followup != nil && ip.IsValid() && e.opt.Followup.Watched(ip) {
			// It scanned the host longer ago; its return is not notified.
			ev.Severity = max(ev.Severity, event.High)
		}
		notifyIt = e.opt.NotifyLogins
		if e.opt.Followup != nil && ip.IsValid() {
			e.opt.Followup.Add(ip, followup.LoginEntry(f, ev.Severity))
		}
	case sshmon.FindBruteforce:
		ev.Kind, ev.Severity = event.SSHBruteforce, event.High
		h.failures = max(h.failures, f.Failures)
		who := src
		if f.Net != "" {
			who = f.Net
			fmt.Fprintf(&b, "Latest address: %s\n", src)
		}
		ev.Title = fmt.Sprintf("SSH brute force from %s: %d failures since %s", who, f.Failures, f.Since.Format("15:04:05"))
		fmt.Fprintf(&b, "Users tried: %s\n", strings.Join(f.TopUsers(10), ", "))
		if !h.scanAt.IsZero() && time.Since(h.scanAt) < 24*time.Hour {
			fmt.Fprintf(&b, "%s scanned the host at %s\n", scannedFrom(h, ip), h.scanAt.Format("2006-01-02 15:04"))
		}
	case sshmon.FindProbe:
		ev.Kind, ev.Severity = event.SSHProbe, event.Low
		notifyIt = false
		if e.opt.Followup != nil && ip.IsValid() {
			e.opt.Followup.Add(ip, followup.ProbeEntry(f))
		}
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
	if f.Kind == sshmon.FindLogin {
		if ip.IsValid() {
			ev.Ban = standing(h.prior(ip, ev.Began()), ev.Began(), "")
		}
		e.publish(ev, notifyIt)
		return
	}
	e.banThenPublish(ev, ip, h, true, notifyIt)
}
