package followup

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
)

// Timeline renders entries oldest first, one line each:
// "MM-DD HH:MM:SS  <label padded to 8>  <text>".
func Timeline(entries []event.Entry, loc *time.Location) string {
	es := Sorted(entries)
	if loc == nil {
		loc = time.Local
	}
	lines := make([]string, 0, len(es))
	for _, e := range es {
		lines = append(lines, fmt.Sprintf("%s  %-8s  %s", e.First.In(loc).Format("01-02 15:04:05"), Label(e), Line(e)))
	}
	return strings.Join(lines, "\n")
}

// Label is the short label of a timeline entry: scan, ssh, ban or its port.
func Label(e event.Entry) string {
	switch e.Kind {
	case event.EntryScan:
		return "scan"
	case event.EntrySSHFailures, event.EntrySSHLogin, event.EntrySSHProbe:
		return "ssh"
	case event.EntryBan:
		return "ban"
	}
	return PortLabel(e)
}

// Sorted returns entries oldest first, in the order Timeline prints them.
func Sorted(entries []event.Entry) []event.Entry {
	es := slices.Clone(entries)
	sortEntries(es)
	return es
}

// PortLabel names the port of a packet-side entry.
func PortLabel(e event.Entry) string {
	if e.Port == 0 {
		return strings.TrimSpace("other ports " + e.Proto)
	}
	return fmt.Sprintf("%d/%s", e.Port, e.Proto)
}

// Line is the text of one timeline entry, without time and label.
func Line(e event.Entry) string {
	n := e.Count
	switch e.Kind {
	case event.EntryScan, event.EntrySSHLogin, event.EntryBan:
		return e.Text
	case event.EntrySSHFailures:
		s := plural(n, "failure")
		if d := e.Last.Sub(e.First).Round(time.Minute); d >= time.Minute {
			s += " in " + shortDuration(d)
		}
		if users := topCounts(e.Users, 5); users != "" {
			s += ": " + users
		}
		if len(e.Methods) > 0 {
			s += " (" + topKeys(e.Methods) + ")"
		}
		return s
	case event.EntrySSHProbe:
		return withSamples(plural(n, "SSH probe"), e.Samples)
	case event.EntrySSHConn:
		return withSamples(plural(n, "SSH connection"), e.Samples)
	case event.EntryData:
		if n == 1 && len(e.Samples) > 0 {
			return e.Samples[0]
		}
		return withSamples(plural(n, "connection"), e.Samples)
	case event.EntryConnect:
		return plural(n, "connection") + ", nothing sent"
	case event.EntryRefused:
		return plural(n, "attempt") + ", refused"
	case event.EntryUDP:
		return withSamples(plural(n, "datagram")+" answered", e.Samples)
	case event.EntryUDPNoReply:
		return plural(n, "datagram") + ", no reply"
	case event.EntryNoReply:
		if e.Blocked {
			return plural(n, "attempt") + ", blocked"
		}
		return plural(n, "attempt") + ", no reply"
	}
	return e.Text
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

func withSamples(s string, samples []string) string {
	if len(samples) == 0 {
		return s
	}
	return s + ": " + strings.Join(samples, "; ")
}

// shortDuration renders a whole-minute duration as "3m", "2h5m" or "2h".
func shortDuration(d time.Duration) string {
	s := strings.TrimSuffix(d.String(), "0s")
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

type kv struct {
	k string
	v int
}

func sortedCounts(m map[string]int) []kv {
	list := make([]kv, 0, len(m))
	for k, v := range m {
		list = append(list, kv{k, v})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].v > list[j].v || list[i].v == list[j].v && list[i].k < list[j].k })
	return list
}

// topCounts renders the n most frequent keys as "k×v, …".
func topCounts(m map[string]int, n int) string {
	list := sortedCounts(m)
	var out []string
	for i, e := range list {
		if i == n {
			out = append(out, fmt.Sprintf("+%d more", len(list)-n))
			break
		}
		out = append(out, e.k+"×"+strconv.Itoa(e.v))
	}
	return strings.Join(out, ", ")
}

// topKeys renders the keys, most frequent first.
func topKeys(m map[string]int) string {
	var out []string
	for _, e := range sortedCounts(m) {
		out = append(out, e.k)
	}
	return strings.Join(out, ", ")
}
