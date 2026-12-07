package web

import (
	"strings"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/event"
)

func TestIndexOverview(t *testing.T) {
	s := newServer(t, scanReport(victim, now), failures(victim, now.Add(time.Minute)),
		&event.Event{ID: "ban-1", Kind: event.Ban, Time: now.Add(2 * time.Minute), Source: victim, Severity: event.High,
			Title: "Banned " + victim},
		&event.Event{ID: "ssh_login-9", Kind: event.SSHLogin, Time: now.Add(3 * time.Minute), Source: "192.0.2.44",
			Severity: event.Critical, Title: "SSH login: root from 192.0.2.44"})
	page := get(t, s, "/")
	tile := func(label string) string {
		i := strings.Index(page, `<span class="tile-label">`+label+`</span>`)
		if i < 0 {
			t.Fatalf("no %q tile:\n%s", label, page)
		}
		rest := page[i:]
		v := rest[strings.Index(rest, `tile-value">`)+len(`tile-value">`):]
		return v[:strings.Index(v, "<")]
	}
	for label, want := range map[string]string{"Scans": "1", "SSH logins": "1", "Failed SSH logins": "3", "Bans": "1"} {
		if got := tile(label); got != want {
			t.Errorf("%s tile shows %s, want %s", label, got, want)
		}
	}
	for _, want := range []string{
		"1 high or critical",         // the root login stands out
		`<svg class="bars"`,          // the activity chart
		`href="/?kind=ssh_failures"`, // tiles and chips filter by kind
	} {
		if !strings.Contains(page, want) {
			t.Errorf("index lacks %q", want)
		}
	}
	if !strings.Contains(page, `<a href="/" aria-current="true">24 hours</a>`) {
		t.Errorf("the 24 hours window is not marked current:\n%s", page)
	}
	// Filters keep each other: a kind chip under a 7-day window keeps it.
	week := get(t, s, "/?since=7d&severity=high")
	if !strings.Contains(week, `href="/?kind=ban&amp;severity=high&amp;since=7d"`) {
		t.Errorf("kind link drops the other filters:\n%s", week)
	}
	if !strings.Contains(week, "Clear filters") {
		t.Error("no way to clear filters")
	}
	// The list is filtered; the tiles still count every kind.
	bans := get(t, s, "/?kind=ban")
	if strings.Contains(bans, "SSH login: root") || tile("SSH logins") != "1" {
		t.Errorf("kind=ban list:\n%s", bans)
	}
}

func TestCommandInCodeFont(t *testing.T) {
	s := newServer(t, scanReport(victim, now))
	page := get(t, s, "/events/s-"+strings.ReplaceAll(victim, ".", "_"))
	if !strings.Contains(page, `<dt>Command</dt><dd class="mono">nmap -sS 192.0.2.10</dd>`) {
		t.Errorf("the scan command is not set in the code font:\n%s", page)
	}
	if !strings.Contains(page, `<dt>Ports probed</dt><dd>1000</dd>`) {
		t.Error("plain facts are set in the code font")
	}
}

func TestEmptyWindowOffersMore(t *testing.T) {
	s := newServer(t, scanReport(victim, now.Add(-72*time.Hour)))
	page := get(t, s, "/")
	if !strings.Contains(page, "Nothing in the last 24 hours") || !strings.Contains(page, `href="/?since=7d"`) {
		t.Errorf("empty window gives no way on:\n%s", page)
	}
}

func TestAgo(t *testing.T) {
	n := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for d, want := range map[time.Duration]string{
		10 * time.Second: "just now", 5 * time.Minute: "5 min ago", 3 * time.Hour: "3 h ago",
		47 * time.Hour: "47 h ago", 72 * time.Hour: "3 days ago", -time.Minute: "just now",
	} {
		if got := ago(n.Add(-d), n); got != want {
			t.Errorf("ago(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		18 * time.Second: "18 s", 4 * time.Minute: "4 min", 2 * time.Hour: "2 h", 125 * time.Minute: "2 h 5 min",
	} {
		if got := duration(d); got != want {
			t.Errorf("duration(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestBuckets(t *testing.T) {
	for span, want := range map[time.Duration]time.Duration{
		time.Hour: 5 * time.Minute, 24 * time.Hour: time.Hour, 7 * 24 * time.Hour: 6 * time.Hour,
		30 * 24 * time.Hour: 24 * time.Hour, 365 * 24 * time.Hour: 30 * 24 * time.Hour,
	} {
		if got := bucketFor(span); got != want {
			t.Errorf("bucketFor(%s) = %s, want %s", span, got, want)
		}
	}
}

func TestChart(t *testing.T) {
	n := time.Date(2026, 12, 6, 12, 30, 0, 0, time.Local)
	a := newActivity(time.Hour, n)
	a.add(n.Add(-90*time.Minute), event.High)
	a.add(n.Add(-90*time.Minute), event.Low)
	a.add(n.Add(-5*time.Minute), event.Medium)
	c := a.chart(n.Add(-3*time.Hour), n, n)
	if c == nil || len(c.Bars) != 4 || c.Max != 2 {
		t.Fatalf("chart = %+v", c)
	}
	if b := c.Bars[2]; len(b.Segs) != 2 || b.Segs[0].Class != "high" || b.Segs[0].H != b.Segs[1].H ||
		!strings.Contains(b.Title, "2 events, 1 high or critical") {
		t.Errorf("bar 2 = %+v", b)
	}
	if len(c.Bars[0].Segs) != 0 || len(c.Bars[1].Segs) != 0 || len(c.Bars[3].Segs) != 1 {
		t.Errorf("bars = %+v", c.Bars)
	}
	if newActivity(time.Hour, n).chart(n.Add(-time.Hour), n, n) != nil {
		t.Error("a chart without events")
	}
	// Day buckets of everything stored start at local midnight.
	d := a.regroup(24 * time.Hour)
	if len(d.counts) != 1 {
		t.Errorf("regrouped into %d days", len(d.counts))
	}
}
