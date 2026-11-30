package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

func (e *Engine) watchable(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsLoopback() && !e.opt.Trusted(ip) && !e.opt.IsLocal(ip)
}

// watchScan starts or extends the watch on a scanner and labels its origin
// with the known indexer it belongs to.
func (e *Engine) watchScan(ctx context.Context, r *scan.Report, ev *event.Event, o *event.Origin) {
	src := r.Source.Unmap()
	if e.opt.Followup == nil || !e.watchable(src) {
		return
	}
	indexer, watched := e.opt.Followup.Indexer(src)
	if !watched {
		indexer = e.opt.Indexers.Match(ctx, src, o)
	}
	o.Indexer = indexer
	origin := *o
	if e.opt.Followup.Scan(src, followup.ScanEntry(r, ev.Severity), &origin, indexer) && e.opt.Watch != nil {
		e.opt.Watch(src, true)
	}
}

func (e *Engine) handleFailure(f sshmon.Finding) {
	ip := f.Entry.Addr.Unmap()
	if !ip.IsValid() {
		return
	}
	ent := followup.FailureEntry(f.Entry.Time, f.Entry.User, f.Entry.Method, max(f.Failures, 1))
	if e.opt.Followup != nil && e.opt.Followup.Add(ip, ent) {
		return
	}
	if e.opt.Failures != nil {
		e.opt.Failures.Add(ip, ent)
	}
}

// Followup hands over the packet tracker's observations of watched
// addresses. It never blocks: when the engine is busy the batch is dropped
// and counted.
func (e *Engine) Followup(obs []scan.Observation) {
	select {
	case e.in <- func(context.Context) { e.handleFollowup(obs) }:
	default:
		e.dropped.Add(int64(len(obs)))
	}
}

func (e *Engine) handleFollowup(obs []scan.Observation) {
	if e.opt.Followup == nil {
		return
	}
	for _, o := range obs {
		sev := event.Low
		if o.Kind == scan.ObsData || o.Kind == scan.ObsUDP {
			sev = event.Medium
		}
		e.opt.Followup.Add(o.Source, event.Entry{Kind: event.EntryKind(o.Kind), First: o.First, Last: o.Last,
			Proto: o.Proto, Port: o.Port, Count: o.Count, Samples: o.Samples, Severity: sev})
	}
}

func (e *Engine) tick(ctx context.Context, now time.Time) {
	if e.opt.Followup != nil {
		for _, a := range e.opt.Followup.Tick(now) {
			e.act(ctx, a)
		}
	}
	if e.opt.Failures != nil {
		for _, ae := range e.opt.Failures.Tick(now) {
			e.storeFailures(ae)
		}
	}
	if now.Sub(e.lastDropLog) >= time.Minute {
		if n := e.dropped.Swap(0); n > 0 {
			e.lastDropLog = now
			e.opt.Log.Warn("follow-up observations dropped: engine busy", "count", n)
		}
		if n := e.droppedScans.Swap(0); n > 0 {
			e.lastDropLog = now
			e.opt.Log.Warn("scan reports dropped: engine busy", "count", n)
		}
	}
}

// drain stores what is pending at a clean stop, without notifying.
func (e *Engine) drain() {
	if e.opt.Followup != nil {
		for _, a := range e.opt.Followup.Drain() {
			e.storeRecords(a)
		}
	}
	if e.opt.Failures != nil {
		for _, ae := range e.opt.Failures.Drain() {
			e.storeFailures(ae)
		}
	}
}

func (e *Engine) act(ctx context.Context, a followup.Action) {
	switch a.Kind {
	case followup.ActReturn:
		e.returnAlert(ctx, a)
	case followup.ActVerdict:
		e.storeRecords(a)
		e.verdict(a)
	case followup.ActExpire:
		e.storeRecords(a)
		if e.opt.Watch != nil {
			e.opt.Watch(a.Addr, false)
		}
	case followup.ActStore:
		e.storeRecords(a)
	}
}

func originLine(a followup.Action) string {
	if a.Origin != nil {
		return a.Origin.String()
	}
	return a.Addr.String()
}

func scanLine(a followup.Action) string {
	if a.Scan.Text == "" {
		return ""
	}
	return fmt.Sprintf("Scanned %s: %s\n", a.Scan.First.Local().Format("2006-01-02 15:04"), a.Scan.Text)
}

// returnDescription says what the first attempt was and how long after the
// scan it came, e.g. "tried SSH 12 min after its scan".
func returnDescription(a followup.Action) string {
	var first *event.Entry
	for i := range a.Report {
		if followup.Trying(a.Report[i].Kind) && (first == nil || a.Report[i].First.Before(first.First)) {
			first = &a.Report[i]
		}
	}
	if first == nil {
		return "came back"
	}
	did := "tried SSH"
	switch first.Kind {
	case event.EntryData:
		did = fmt.Sprintf("connected to %d/%s", first.Port, first.Proto)
	case event.EntryUDP:
		did = fmt.Sprintf("sent data to %d/%s", first.Port, first.Proto)
	}
	after := first.First.Sub(a.Scan.Last)
	switch {
	case after < time.Minute:
		return did + " within a minute of its scan"
	case after < 2*time.Hour:
		return fmt.Sprintf("%s %d min after its scan", did, int(after.Minutes()))
	}
	return fmt.Sprintf("%s %dh after its scan", did, int(after.Hours()))
}

func sinceScan(entries []event.Entry) []event.Entry {
	var out []event.Entry
	for _, x := range entries {
		if x.Kind != event.EntryScan {
			out = append(out, x)
		}
	}
	return out
}

// returnAlert stores that a scanner came back, and bans it if ban.on says so.
// It is not notified: the verdict tells it, and brute force and logins have
// their own events.
func (e *Engine) returnAlert(ctx context.Context, a followup.Action) {
	ev := &event.Event{
		Time: a.At, Kind: event.ScanReturn, Severity: a.Severity, Host: e.opt.Hostname, Source: a.Addr.String(),
		Title:    "Scanner came back: " + a.Addr.String() + " " + returnDescription(a),
		Summary:  "Source: " + originLine(a) + "\n" + scanLine(a) + "Since then:\n" + followup.Timeline(sinceScan(a.Report), time.Local),
		Details:  followup.Timeline(a.Report, time.Local),
		Origin:   a.Origin,
		Followup: &event.Followup{What: a.What, Verdict: a.Line, Indexer: a.Indexer, ScanAt: a.ScanAt, Scan: scanOf(a), Entries: a.Report},
	}
	e.banThenPublish(ev, a.Addr, e.history(a.Addr), proven(a.Report), false)
}

// proven reports whether entries include a connection that completed a TCP
// handshake: client data, an SSH session, or anything sshd logged.
func proven(entries []event.Entry) bool {
	for _, x := range entries {
		switch x.Kind {
		case event.EntryData, event.EntrySSHConn, event.EntrySSHLogin, event.EntrySSHFailures:
			return true
		}
	}
	return false
}

func (e *Engine) verdict(a followup.Action) {
	title := "Verdict for " + a.Addr.String() + ": " + a.Line
	if !a.First {
		title = fmt.Sprintf("Verdict update for %s: %s (+%d new)", a.Addr, a.Line, len(a.Report))
	}
	e.publish(&event.Event{
		Ban:  standing(e.history(a.Addr).prior(a.Addr, a.At), a.At, ""),
		Time: a.At, Kind: event.ScanVerdict, Severity: a.Severity, Host: e.opt.Hostname, Source: a.Addr.String(),
		Title:    title,
		Summary:  "Source: " + originLine(a) + "\nVerdict: " + a.Line + "\n" + strings.TrimSuffix(scanLine(a), "\n"),
		Details:  followup.Timeline(a.Report, time.Local),
		Origin:   a.Origin,
		Followup: &event.Followup{What: a.What, Verdict: a.Line, Indexer: a.Indexer, ScanAt: a.ScanAt, Scan: scanOf(a), First: a.First, Entries: a.Report},
	}, true)
}

// storeRecords writes the entries only records hold: packet-side ones as a
// scan_followup event, SSH failures as an ssh_failures event.
func (e *Engine) storeRecords(a followup.Action) {
	var pkts, fails []event.Entry
	for _, x := range a.Records {
		if x.Kind == event.EntrySSHFailures {
			fails = append(fails, x)
		} else {
			pkts = append(pkts, x)
		}
	}
	at := a.At
	if at.IsZero() {
		at = time.Now()
	}
	src := a.Addr.String()
	if len(pkts) > 0 {
		n := 0
		for _, x := range pkts {
			n += x.Count
		}
		e.publish(&event.Event{
			Time: at, Kind: event.ScanFollowup, Severity: event.Low, Host: e.opt.Hostname, Source: src,
			Title:    "Follow-up from " + src + ": " + attempts(n),
			Summary:  followup.Timeline(pkts, time.Local),
			Origin:   a.Origin,
			Followup: &event.Followup{Indexer: a.Indexer, ScanAt: a.ScanAt, Scan: scanOf(a), Entries: pkts},
		}, false)
	}
	for _, x := range fails {
		e.publishFailures(at, a.Addr, x, a.Origin, &event.Followup{Indexer: a.Indexer, ScanAt: a.ScanAt, Scan: scanOf(a)})
	}
}

// scanOf is the watch's scan entry, stored with its records so a restart can
// rebuild a watch whose scan event it no longer replays.
func scanOf(a followup.Action) *event.Entry {
	if a.Scan.Kind == "" {
		return nil
	}
	sc := a.Scan
	return &sc
}

func attempts(n int) string {
	if n == 1 {
		return "1 connection attempt"
	}
	return fmt.Sprintf("%d connection attempts", n)
}

func (e *Engine) storeFailures(ae followup.AddrEntry) {
	e.publishFailures(time.Now(), ae.Addr, ae.Entry, nil, &event.Followup{})
}

func (e *Engine) publishFailures(at time.Time, ip netip.Addr, x event.Entry, o *event.Origin, fu *event.Followup) {
	src := ip.String()
	fu.Entries = []event.Entry{x}
	e.publish(&event.Event{
		Time: at, Kind: event.SSHFailures, Severity: event.Low, Host: e.opt.Hostname, Source: src,
		Title:    fmt.Sprintf("SSH failures from %s: %s", src, followup.Line(x)),
		Summary:  followup.Timeline([]event.Entry{x}, time.Local),
		Origin:   o,
		Followup: fu,
	}, false)
}

// Restore rebuilds the follow-up watches and the bans issued from the store
// (call before Run) and returns the watched addresses, for the packet tracker.
func (e *Engine) Restore(path string, since time.Time) ([]netip.Addr, error) {
	err := event.ReadAllRotated(path, since, func(ev *event.Event) {
		e.restoreBan(ev)
		if e.opt.Followup != nil {
			e.opt.Followup.Restore(ev)
		}
	})
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if e.opt.Followup == nil {
		return nil, err
	}
	return e.opt.Followup.Addresses(), err
}
