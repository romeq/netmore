package web

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/followup"
)

// kindLabels name event kinds for people; kinds without one show as stored.
var kindLabels = map[event.Kind]string{
	event.ScanAlert:     "Scan detected",
	event.ScanReport:    "Scan report",
	event.SSHLogin:      "SSH login",
	event.SSHBruteforce: "SSH brute force",
	event.SSHProbe:      "SSH probe",
	event.SSHLogout:     "SSH logout",
	event.Ban:           "Ban",
	event.Test:          "Test",
	event.SetupWarning:  "Setup warning",
	event.ScanReturn:    "Scanner came back",
	event.ScanVerdict:   "Scanner verdict",
	event.ScanFollowup:  "Scanner follow-up",
	event.SSHFailures:   "Failed SSH logins",
}

func kindLabel(k event.Kind) string {
	if l, ok := kindLabels[k]; ok {
		return l
	}
	return string(k)
}

// verdictSeverity colours a source's verdict by how much it should worry.
var verdictSeverity = map[string]event.Severity{
	followup.WhatLogin:     event.Critical,
	followup.WhatCameBack:  event.High,
	followup.WhatBlocked:   event.Medium,
	followup.WhatNoReply:   event.Medium,
	followup.WhatRescanned: event.Medium,
	followup.WhatLeft:      event.Low,
	followup.WhatNever:     event.Info,
}

// stamp is a time as pages show it: Text in local time, Full with the date
// and zone, ISO for <time datetime>, Rel how long before the page.
type stamp struct {
	Text string
	Full string
	ISO  string
	Rel  string
}

func stampOf(t, now time.Time) stamp {
	l := t.Local()
	return stamp{Text: l.Format("15:04:05"), Full: l.Format("Mon 2 Jan 2006 15:04:05 MST"), ISO: l.Format(time.RFC3339),
		Rel: ago(t, now)}
}

// ago says briefly how long before now t was.
func ago(t, now time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return strconv.Itoa(int(d/time.Minute)) + " min ago"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + " h ago"
	default:
		return strconv.Itoa(int(d/(24*time.Hour))) + " days ago"
	}
}

// dayOf names the local day of t: Today, Yesterday or its date.
func dayOf(t, now time.Time) string {
	y, m, d := t.Local().Date()
	day := time.Date(y, m, d, 0, 0, 0, 0, time.Local)
	ny, nm, nd := now.Local().Date()
	today := time.Date(ny, nm, nd, 0, 0, 0, 0, time.Local)
	switch {
	case day.Equal(today):
		return "Today"
	case day.Equal(today.AddDate(0, 0, -1)):
		return "Yesterday"
	case y == ny:
		return day.Format("Monday 2 January")
	}
	return day.Format("Monday 2 January 2006")
}

// duration is d for people: "18 s", "4 min", "2 h 5 min".
func duration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return strconv.Itoa(int(d.Round(time.Second)/time.Second)) + " s"
	case d < time.Hour:
		return strconv.Itoa(int(d.Round(time.Minute)/time.Minute)) + " min"
	}
	d = d.Round(time.Minute)
	h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
	if m == 0 {
		return strconv.Itoa(h) + " h"
	}
	return fmt.Sprintf("%d h %d min", h, m)
}

// fact is one labelled value. Mono sets commands and keys in the code font.
type fact struct {
	Label string
	Value string
	Mono  bool
}

func originFacts(o *event.Origin) []fact {
	if o == nil {
		return nil
	}
	var fs []fact
	add := func(label, v string) {
		if v != "" {
			fs = append(fs, fact{Label: label, Value: v})
		}
	}
	add("Reverse DNS", strings.Join(o.ReverseDNS, ", "))
	add("Location", strings.Trim(strings.TrimSpace(o.City+", "+o.Country), ", "))
	if o.ASN != 0 {
		add("Network owner", strings.TrimSpace(fmt.Sprintf("AS%d %s", o.ASN, o.ASOrg)))
	}
	add("Network", o.Network)
	if o.Hops > 0 {
		add("Distance", fmt.Sprintf("about %d hops", o.Hops))
	}
	add("Operating system", o.OSGuess)
	add("MAC address", o.MAC)
	add("Known indexer", o.Indexer)
	return fs
}

// where is the short origin a list shows next to an address.
func where(o *event.Origin) string {
	if o == nil {
		return ""
	}
	switch {
	case o.Indexer != "":
		return o.Indexer
	case o.Country != "":
		return o.Country
	case len(o.ReverseDNS) > 0:
		return o.ReverseDNS[0]
	}
	return o.Network
}

// countsText joins the largest counts as "root×3, admin×2".
func countsText(m map[string]int, n int) string {
	var parts []string
	for _, c := range top(m, n) {
		parts = append(parts, c.Name+"×"+strconv.Itoa(c.N))
	}
	if len(m) > n {
		parts = append(parts, fmt.Sprintf("%d more", len(m)-n))
	}
	return strings.Join(parts, ", ")
}

type count struct {
	Name string
	N    int
}

// top returns the n largest counts, ties by name.
func top(m map[string]int, n int) []count {
	out := make([]count, 0, len(m))
	for k, v := range m {
		out = append(out, count{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].N > out[j].N || out[i].N == out[j].N && out[i].Name < out[j].Name })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Severity groups of the activity chart, stacked from the bottom.
const (
	groupHigh = iota // high and critical
	groupMedium
	groupLow // low and info
	groups
)

func groupOf(s event.Severity) int {
	switch {
	case s >= event.High:
		return groupHigh
	case s == event.Medium:
		return groupMedium
	}
	return groupLow
}

var groupClass = [groups]string{"high", "medium", "low"}

// bucketSizes are the chart's bar widths; the first that gives at most
// maxBars bars over the window is used.
var bucketSizes = []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour,
	12 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour}

const maxBars = 48

func bucketFor(span time.Duration) time.Duration {
	for _, b := range bucketSizes {
		if span/b < maxBars {
			return b
		}
	}
	return bucketSizes[len(bucketSizes)-1]
}

// activity counts events per bucket and severity group. Buckets are aligned
// to local time (as of the page), so day bars start at midnight.
type activity struct {
	size   time.Duration
	offset int64
	counts map[int64]*[groups]int
}

func newActivity(size time.Duration, now time.Time) *activity {
	_, off := now.Zone()
	return &activity{size: size, offset: int64(off), counts: map[int64]*[groups]int{}}
}

func (a *activity) key(t time.Time) int64 {
	s := int64(a.size / time.Second)
	v := t.Unix() + a.offset
	if v < 0 {
		return (v - s + 1) / s
	}
	return v / s
}

func (a *activity) add(t time.Time, sev event.Severity) {
	k := a.key(t)
	c := a.counts[k]
	if c == nil {
		c = new([groups]int)
		a.counts[k] = c
	}
	c[groupOf(sev)]++
}

// regroup returns the counts in buckets of size, a multiple of a's.
func (a *activity) regroup(size time.Duration) *activity {
	b := &activity{size: size, offset: a.offset, counts: map[int64]*[groups]int{}}
	for k, c := range a.counts {
		t := time.Unix(k*int64(a.size/time.Second)-a.offset, 0)
		nk := b.key(t)
		if b.counts[nk] == nil {
			b.counts[nk] = new([groups]int)
		}
		for g := range c {
			b.counts[nk][g] += c[g]
		}
	}
	return b
}

type segment struct {
	Class      string
	X, Y, W, H string
}

type bar struct {
	X, W  string
	Title string
	Segs  []segment
}

// chart is the activity chart: bars in a 1000×100 view box, stretched to the
// page's width, with the time range under it.
type chart struct {
	Bars  []bar
	From  string
	To    string
	Label string
	Max   int
}

const chartW, chartH = 1000.0, 100.0

func num(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) }

// chart draws the buckets from from to to.
func (a *activity) chart(from, to, now time.Time) *chart {
	first, last := a.key(from), a.key(to)
	n := int(last - first + 1)
	if n <= 0 || n > 4*maxBars {
		return nil
	}
	peak, total := 0, 0
	for k := first; k <= last; k++ {
		if c := a.counts[k]; c != nil {
			peak = max(peak, c[0]+c[1]+c[2])
			total += c[0] + c[1] + c[2]
		}
	}
	if total == 0 {
		return nil
	}
	ch := &chart{Max: peak, Label: fmt.Sprintf("Events over time: %d in %d bars of %s, at most %d in one", total, n,
		duration(a.size), peak)}
	w := chartW / float64(n)
	gap := min(w*0.2, 4)
	layout := "Mon 2 Jan 15:04"
	if a.size >= 24*time.Hour {
		layout = "Mon 2 Jan"
	}
	for i := range n {
		k := first + int64(i)
		start := time.Unix(k*int64(a.size/time.Second)-a.offset, 0).Local()
		b := bar{X: num(float64(i)*w + gap/2), W: num(w - gap)}
		c := a.counts[k]
		if c == nil {
			c = new([groups]int)
		}
		sum := c[0] + c[1] + c[2]
		b.Title = fmt.Sprintf("%s: %d events", start.Format(layout), sum)
		if c[groupHigh] > 0 {
			b.Title += fmt.Sprintf(", %d high or critical", c[groupHigh])
		}
		y := chartH
		for g := range groups {
			if c[g] == 0 {
				continue
			}
			h := float64(c[g]) / float64(peak) * (chartH - 4)
			y -= h
			b.Segs = append(b.Segs, segment{Class: groupClass[g], X: b.X, Y: num(y), W: b.W, H: num(h)})
		}
		ch.Bars = append(ch.Bars, b)
	}
	ch.From = time.Unix(first*int64(a.size/time.Second)-a.offset, 0).Local().Format(layout)
	ch.To = "now"
	if now.Sub(to) > a.size {
		ch.To = to.Local().Format(layout)
	}
	return ch
}
