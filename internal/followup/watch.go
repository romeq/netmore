package followup

import (
	"net/netip"
	"sort"
	"time"

	"github.com/romeq/netmore/internal/event"
)

// Config sets the timers of a Watcher (followup.* in the configuration).
type Config struct {
	// Window: how long an address stays watched after its latest activity.
	Window time.Duration
	// Quiet: silence after which an address with 2 or more entries gets its
	// first verdict.
	Quiet time.Duration
	// Interval: after the first verdict, how often new entries are sent.
	Interval time.Duration
	// MaxWait: the first verdict goes out at the latest this long after the
	// address's second entry.
	MaxWait time.Duration
	// ReturnDelay gathers what arrives together before the return alert.
	ReturnDelay time.Duration
	// ScanGap: a scan starting within this of the previous one's end
	// continues it (detection.session_idle).
	ScanGap        time.Duration
	MaxWatched     int
	BruteThreshold int
	// StoreEvery: how long new records wait to be stored when no verdict
	// stores them earlier; 0 leaves them to the verdicts.
	StoreEvery time.Duration
}

type ActionKind uint8

const (
	// ActReturn: send the return alert.
	ActReturn ActionKind = iota + 1
	// ActVerdict: store Records, then send a verdict notification.
	ActVerdict
	// ActExpire: the watch ended; store Records (if any) and stop watching.
	ActExpire
	// ActStore: store Records without notifying.
	ActStore
)

// Action is something the engine must do for a watched address.
type Action struct {
	Kind ActionKind
	Addr netip.Addr
	At   time.Time
	// Report: for a return alert, the entries so far; for a verdict, the
	// whole timeline (First) or the entries new since the last one.
	Report []event.Entry
	// Records: pending entries that are only stored through scan_followup /
	// ssh_failures records; store them before notifying.
	Records  []event.Entry
	First    bool
	What     string
	Line     string
	Indexer  string
	Severity event.Severity
	ScanAt   time.Time
	// Scan is the watch's first scan entry.
	Scan   event.Entry
	Origin *event.Origin
}

type watch struct {
	addr         netip.Addr
	origin       *event.Origin
	indexer      string
	scan         event.Entry // first scan
	lastScan     event.Entry
	notified     Tally
	pending      *Batch // entries not yet notified
	unstored     *Batch // recorded-kind entries not yet written to the store
	notifiedActs int
	actions      int
	secondAt     time.Time
	lastActivity time.Time
	past         []event.Past // what it did, without lastScan; see addPast
	bannedAt     time.Time
	returnDue    time.Time
	returnSent   bool
	firstSent    bool
	nextAt       time.Time
	storeAt      time.Time // when unstored is due; zero while it is empty
}

// Watcher keeps one watch per address that scanned the host and decides when
// to send the return alert and verdict notifications. It holds no clock:
// times come from the entries and from Tick. Not safe for concurrent use.
type Watcher struct {
	cfg     Config
	watches map[netip.Addr]*watch
	evicted []*watch
	// restoreBans holds ban entries replayed before their address's scan
	// event (the ban is stored first).
	restoreBans map[netip.Addr][]event.Entry
}

func NewWatcher(cfg Config) *Watcher {
	if cfg.MaxWatched <= 0 {
		cfg.MaxWatched = 50000
	}
	return &Watcher{cfg: cfg, watches: map[netip.Addr]*watch{}}
}

func (w *Watcher) Watched(addr netip.Addr) bool { return w.watches[addr.Unmap()] != nil }

// Indexer returns the known indexer the watched address belongs to.
func (w *Watcher) Indexer(addr netip.Addr) (string, bool) {
	wt := w.watches[addr.Unmap()]
	if wt == nil {
		return "", false
	}
	return wt.indexer, true
}

// Addresses lists the watched addresses.
func (w *Watcher) Addresses() []netip.Addr {
	out := make([]netip.Addr, 0, len(w.watches))
	for a := range w.watches {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

func (wt *watch) activity(e event.Entry) {
	last := e.Last
	if last.IsZero() {
		last = e.First
	}
	if last.After(wt.lastActivity) {
		wt.lastActivity = last
	}
}

func (wt *watch) count(e event.Entry, n int) {
	wt.actions += n
	if wt.actions >= 2 && wt.secondAt.IsZero() {
		wt.secondAt = e.First
	}
}

// Scan starts a watch for addr with its scan entry, or extends the existing
// watch with a further scan. It reports whether a new watch started.
func (w *Watcher) Scan(addr netip.Addr, e event.Entry, origin *event.Origin, indexer string) bool {
	addr = addr.Unmap()
	if e.First.IsZero() {
		e.First = e.Last
	}
	wt := w.watches[addr]
	if wt == nil {
		if len(w.watches) >= w.cfg.MaxWatched {
			w.evictOldest()
		}
		wt = &watch{addr: addr, origin: origin, indexer: indexer, scan: e, lastScan: e,
			pending: NewBatch(w.cfg.BruteThreshold), unstored: NewBatch(w.cfg.BruteThreshold)}
		w.watches[addr] = wt
		wt.pending.Add(e)
		wt.count(e, 1)
		wt.activity(e)
		return true
	}
	// Connections recognised as part of this scan only now are reported as
	// the scan, not as follow-ups.
	keep := func(x event.Entry) bool {
		return !Packet(x.Kind) && (x.Kind != event.EntrySSHProbe || x.First.After(e.Last))
	}
	wt.pending.DropSince(e.First, keep)
	wt.unstored.DropSince(e.First, keep)
	wt.dropScanned(e)
	wt.recount()
	if !wt.returnSent {
		wt.returnDue = time.Time{}
		for _, x := range wt.pending.Entries() {
			if Trying(x.Kind) {
				wt.returnDue = x.First.Add(w.cfg.ReturnDelay)
				break
			}
		}
	}
	if e.ID == wt.lastScan.ID || !e.First.After(wt.lastScan.Last.Add(w.cfg.ScanGap)) {
		// The same scan (alert, then report) or a continuation of it.
		e.ID = wt.lastScan.ID
		if e.First.After(wt.lastScan.First) {
			e.First = wt.lastScan.First
		}
		if e.Last.Before(wt.lastScan.Last) {
			e.Last = wt.lastScan.Last
		}
		wt.lastScan = e
		if wt.scan.ID == e.ID {
			wt.scan = e
		}
		if wt.pendingHas(e.ID) {
			wt.pending.Add(e)
		}
		wt.activity(e)
		return false
	}
	if prev, ok := pastOfEntry(wt.lastScan); ok {
		wt.addPast(prev, w.cfg.ScanGap)
	}
	wt.lastScan = e
	wt.pending.Add(e)
	wt.count(e, 1)
	wt.activity(e)
	return false
}

// recount recomputes the activity count (and when it reached 2) after
// pending entries were dropped.
func (wt *watch) recount() {
	wt.actions = wt.notifiedActs
	if wt.notifiedActs < 2 {
		wt.secondAt = time.Time{}
	}
	for _, x := range wt.pending.Entries() {
		if Countable(x.Kind) {
			wt.count(x, x.Count)
		}
	}
}

func (wt *watch) pendingHas(scanID string) bool {
	return wt.pending.m[batchKey{kind: event.EntryScan, id: scanID}] != nil
}

func (w *Watcher) evictOldest() {
	var oldest *watch
	for _, wt := range w.watches {
		if oldest == nil || wt.lastActivity.Before(oldest.lastActivity) {
			oldest = wt
		}
	}
	if oldest != nil {
		delete(w.watches, oldest.addr)
		w.evicted = append(w.evicted, oldest)
	}
}

// Add records an entry for a watched address. It reports false (and does
// nothing) when addr is not watched.
func (w *Watcher) Add(addr netip.Addr, e event.Entry) bool {
	wt := w.watches[addr.Unmap()]
	if wt == nil {
		return false
	}
	w.add(wt, e, true)
	return true
}

// add records e; live entries that only records hold are also queued for
// storing, restored ones were stored already.
func (w *Watcher) add(wt *watch, e event.Entry, live bool) {
	if e.Kind == event.EntryNoReply && !wt.bannedAt.IsZero() && !e.First.Before(wt.bannedAt) {
		e.Blocked = true
	}
	if p, ok := pastOfEntry(e); ok {
		wt.addPast(p, w.cfg.ScanGap)
	}
	wt.pending.Add(e)
	if live && Recorded(e.Kind) {
		wt.unstored.Add(e)
	}
	if Countable(e.Kind) {
		wt.count(e, e.Count)
		wt.activity(e)
	}
	if Trying(e.Kind) && !wt.returnSent && wt.returnDue.IsZero() {
		wt.returnDue = e.First.Add(w.cfg.ReturnDelay)
	}
}

// Banned records that NetMore banned addr at t; later unanswered attempts
// count as blocked.
func (w *Watcher) Banned(addr netip.Addr, at time.Time) {
	if wt := w.watches[addr.Unmap()]; wt != nil && wt.bannedAt.IsZero() {
		wt.bannedAt = at
	}
}

func (wt *watch) tally() Tally {
	t := wt.notified
	for _, e := range wt.pending.Entries() {
		t.Add(e)
	}
	return t
}

func (w *Watcher) action(wt *watch, k ActionKind, now time.Time) Action {
	return Action{Kind: k, Addr: wt.addr, At: now, Indexer: wt.indexer, ScanAt: wt.scan.First, Scan: wt.scan, Origin: wt.origin}
}

// Tick returns what is due at now: return alerts, verdict notifications and
// expired watches.
func (w *Watcher) Tick(now time.Time) []Action {
	var out []Action
	for _, wt := range w.evicted {
		a := w.action(wt, ActExpire, now)
		a.Records = wt.unstored.Entries()
		out = append(out, a)
	}
	w.evicted = nil
	for addr, wt := range w.watches {
		if !wt.returnSent && !wt.returnDue.IsZero() && !now.Before(wt.returnDue) {
			wt.returnSent = true
			t := wt.tally()
			a := w.action(wt, ActReturn, now)
			a.Report = wt.pending.Entries()
			a.What, a.Line = Verdict(t, wt.indexer)
			a.Severity = event.Medium
			if t.Login > 0 {
				a.Severity = event.High
			} else if wt.indexer != "" {
				a.Severity = event.Low
			}
			out = append(out, a)
		}
		switch {
		case !wt.firstSent:
			quiet := now.Sub(wt.lastActivity) >= w.cfg.Quiet
			waited := !wt.secondAt.IsZero() && now.Sub(wt.secondAt) >= w.cfg.MaxWait
			if wt.actions >= 2 && (quiet || waited) {
				out = append(out, w.verdict(wt, now, true))
				wt.firstSent = true
				wt.nextAt = now.Add(w.cfg.Interval)
			}
		case !now.Before(wt.nextAt):
			if wt.news() {
				out = append(out, w.verdict(wt, now, false))
			}
			for !wt.nextAt.After(now) {
				wt.nextAt = wt.nextAt.Add(w.cfg.Interval)
			}
		}
		switch {
		case w.cfg.StoreEvery <= 0 || wt.unstored.Len() == 0:
			wt.storeAt = time.Time{}
		case wt.storeAt.IsZero():
			wt.storeAt = now.Add(w.cfg.StoreEvery)
		case !now.Before(wt.storeAt):
			a := w.action(wt, ActStore, now)
			a.Records = wt.unstored.Entries()
			out = append(out, a)
			wt.unstored = NewBatch(w.cfg.BruteThreshold)
			wt.storeAt = time.Time{}
		}
		if now.Sub(wt.lastActivity) >= w.cfg.Window {
			a := w.action(wt, ActExpire, now)
			a.Records = wt.unstored.Entries()
			out = append(out, a)
			delete(w.watches, addr)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Addr != out[j].Addr {
			return out[i].Addr.Less(out[j].Addr)
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

// news reports whether the address did something since the last verdict.
func (wt *watch) news() bool {
	for _, e := range wt.pending.m {
		if Countable(e.Kind) {
			return true
		}
	}
	return false
}

func (w *Watcher) verdict(wt *watch, now time.Time, first bool) Action {
	t := wt.tally()
	report := wt.pending.Entries()
	a := w.action(wt, ActVerdict, now)
	a.First = first
	a.Report = report
	a.Records = wt.unstored.Entries()
	a.What, a.Line = Verdict(t, wt.indexer)
	a.Severity = NotifySeverity(report, t, wt.indexer)
	wt.markNotified(t)
	wt.unstored = NewBatch(w.cfg.BruteThreshold)
	return a
}

func (wt *watch) markNotified(t Tally) {
	wt.notified = t
	wt.notifiedActs = wt.actions
	wt.pending = NewBatch(wt.pending.threshold)
}

// tallyFloor is the least a stored verdict says about a watch, for a
// restore that no longer sees the entries behind it.
func tallyFloor(what string) Tally {
	switch what {
	case WhatLogin:
		return Tally{Scans: 1, Login: 1}
	case WhatCameBack:
		return Tally{Scans: 1, Answered: 1}
	case WhatBlocked:
		return Tally{Scans: 1, Blocked: 1}
	case WhatNoReply:
		return Tally{Scans: 1, NoReply: 1}
	case WhatRescanned:
		return Tally{Scans: 2}
	}
	return Tally{}
}

func maxTally(a, b Tally) Tally {
	return Tally{Scans: max(a.Scans, b.Scans), Login: max(a.Login, b.Login), Answered: max(a.Answered, b.Answered),
		Blocked: max(a.Blocked, b.Blocked), NoReply: max(a.NoReply, b.NoReply)}
}

// Restore replays a stored event (in file order) into the watch state,
// without producing actions for the past. Entries restored from records
// are not stored again.
func (w *Watcher) Restore(ev *event.Event) {
	addr, err := netip.ParseAddr(ev.Source)
	if err != nil {
		return
	}
	addr = addr.Unmap()
	if ev.Kind == event.ScanAlert || ev.Kind == event.ScanReport {
		if ev.Scan == nil {
			return
		}
		indexer := ""
		if ev.Origin != nil {
			indexer = ev.Origin.Indexer
		}
		w.restoreScan(addr, ScanEntry(ev.Scan, ev.Severity), ev.Origin, indexer)
		return
	}
	wt := w.watches[addr]
	if wt == nil && ev.Followup != nil && ev.Followup.Scan != nil {
		// The watch outlived the replayed window: its scan event is older,
		// but its records name the scan.
		w.restoreScan(addr, *ev.Followup.Scan, ev.Origin, ev.Followup.Indexer)
		wt = w.watches[addr]
	}
	if wt == nil {
		if ev.Kind == event.Ban {
			if w.restoreBans == nil {
				w.restoreBans = map[netip.Addr][]event.Entry{}
			}
			w.restoreBans[addr] = append(w.restoreBans[addr], FromEvent(ev)...)
		}
		return
	}
	switch ev.Kind {
	case event.Ban:
		w.restoreBan(wt, FromEvent(ev))
	case event.SSHLogin, event.SSHProbe, event.ScanFollowup, event.SSHFailures:
		for _, e := range FromEvent(ev) {
			// A roll-up of failures from before the scan is not a follow-up.
			if Recorded(e.Kind) && e.Last.Before(wt.scan.First) {
				continue
			}
			w.add(wt, e, false)
		}
	case event.ScanReturn:
		wt.returnSent = true
	case event.ScanVerdict:
		t := wt.tally()
		if ev.Followup != nil {
			t = maxTally(t, tallyFloor(ev.Followup.What))
		}
		wt.markNotified(t)
		wt.unstored = NewBatch(w.cfg.BruteThreshold)
		wt.firstSent = true
		wt.nextAt = ev.Time.Add(w.cfg.Interval)
	}
}

func (w *Watcher) restoreScan(addr netip.Addr, e event.Entry, origin *event.Origin, indexer string) {
	if !w.Scan(addr, e, origin, indexer) {
		return
	}
	wt := w.watches[addr]
	wt.unstored = NewBatch(w.cfg.BruteThreshold) // the scan event itself is stored
	if bans := w.restoreBans[addr]; len(bans) > 0 {
		delete(w.restoreBans, addr)
		w.restoreBan(wt, bans)
	}
}

func (w *Watcher) restoreBan(wt *watch, bans []event.Entry) {
	for _, b := range bans {
		if b.Last.Before(wt.scan.First.Add(-time.Minute)) {
			continue // an earlier episode's ban
		}
		if wt.bannedAt.IsZero() || b.First.Before(wt.bannedAt) {
			wt.bannedAt = b.First
		}
		w.add(wt, b, false)
	}
}

// Drain returns, for a clean stop, the entries that only records hold and
// are not stored yet, so they can be stored.
func (w *Watcher) Drain() []Action {
	var out []Action
	for _, wt := range w.watches {
		rec := wt.unstored.Entries()
		if len(rec) == 0 {
			continue
		}
		a := w.action(wt, ActStore, time.Time{})
		a.Records = rec
		out = append(out, a)
		wt.unstored = NewBatch(w.cfg.BruteThreshold)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.Less(out[j].Addr) })
	return out
}
