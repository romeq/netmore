package notify

import (
	"fmt"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/event"
)

// outcome says whether e's source is banned, or "" when that is not worth a
// line.
func outcome(e *event.Event, long bool) string {
	b := e.Ban
	if b == nil {
		switch e.Kind {
		case event.ScanAlert:
			return "Not banned yet"
		case event.ScanReport, event.ScanVerdict, event.SSHBruteforce:
			return "Not banned"
		}
		return ""
	}
	if e.Kind == event.ScanVerdict && b.State == event.BanActive && b.Prior != nil {
		return verdictBan(e, long)
	}
	first := banPhrase(b, long)
	p := b.Prior
	if p == nil {
		return first
	}
	began := e.Began()
	before := "before " + eventNoun(e.Kind)
	switch {
	case p.During:
		when := fmt.Sprintf("during %s, at %s%s", eventNoun(e.Kind), clockTime(p.At, e.Time), banDetail(p.Backends))
		if b.State == event.BanDone {
			return "Banned " + when + "; banned again" + banDetail(b.Backends)
		}
		return "Banned " + when
	case p.InForce(began):
		s := fmt.Sprintf("Already banned %s, at %s%s", before, clockTime(p.At, e.Time), banDetail(p.Backends))
		switch {
		case e.Kind == event.SSHLogin:
			s += ", yet it got through"
		case e.Scan != nil && e.Scan.Count("open") > 0:
			s += ", yet it saw open ports"
		}
		switch {
		case e.Kind == event.SSHLogin:
		case b.State == event.BanDone:
			s += "; banned again" + banDetail(b.Backends)
		case b.State == event.BanPending, b.State == event.BanFailed:
			s += "; " + lowerFirst(first)
		}
		return s
	case e.Kind == event.SSHLogin:
		return ""
	case p.Expired(began):
		return first + fmt.Sprintf("; an earlier ban ended %s, at %s", before, clockTime(p.Until, e.Time))
	}
	return first + fmt.Sprintf("; last banned %s, at %s%s", before, clockTime(p.At, e.Time), banDetail(p.Backends))
}

// bannedBefore reports whether e's source was already banned when what e
// reports began.
func bannedBefore(e *event.Event) bool {
	return e.Ban != nil && e.Ban.Prior != nil && !e.Ban.Prior.During && e.Ban.Prior.InForce(e.Began())
}

func eventNoun(k event.Kind) string {
	switch k {
	case event.ScanAlert, event.ScanReport:
		return "this scan"
	case event.SSHLogin:
		return "this login"
	case event.SSHBruteforce:
		return "these attempts"
	}
	return "this"
}

func banPhrase(b *event.BanOutcome, long bool) string {
	switch b.State {
	case event.BanDone:
		s := "Banned" + bannedBy(b.Backends, long)
		for _, x := range b.Backends {
			if x.Err != "" {
				s += "; failed via " + backendName(x.Name) + errorText(x.Err, long)
			}
		}
		if b.NetReason != "" {
			s += "; not its network"
			if long {
				s += " " + line(b.NetReason)
			}
		}
		return s
	case event.BanActive:
		return "Already banned"
	case event.BanPending:
		return "Ban requested, not confirmed yet"
	case event.BanFailed:
		var via []string
		for _, x := range b.Backends {
			if x.Err != "" {
				via = append(via, backendName(x.Name)+errorText(x.Err, long))
			}
		}
		return "Ban failed via " + strings.Join(via, ", ")
	}
	if b.Reason != "" {
		return "Not banned: " + line(b.Reason)
	}
	for _, x := range b.Backends {
		if x.Exempt != "" {
			return "Not banned: " + line(x.Exempt)
		}
	}
	return "Not banned"
}

func errorText(err string, long bool) string {
	if !long {
		return ""
	}
	return " (" + line(err) + ")"
}

// banDetail is for how long and through what a ban was, without the reasons.
func banDetail(bs []event.BanBackend) string { return bannedBy(bs, false) }

// bannedBy groups the backends that banned the same thing for the same time:
// " with <network> for 24h via CrowdSec, and the address only via fail2ban".
func bannedBy(bs []event.BanBackend, long bool) string {
	wide := false
	for _, b := range bs {
		wide = wide || b.Banned() && b.Net != ""
	}
	type group struct {
		what, note string
		via        []string
	}
	var groups []*group
	for _, b := range bs {
		if !b.Banned() {
			continue
		}
		what := ""
		switch {
		case b.Net != "":
			what = " with " + b.Net
		case wide || b.Note != "":
			what = " the address only"
		}
		if b.Duration > 0 {
			what += " for " + duration(b.Duration)
		}
		note := ""
		if long {
			note = strings.TrimPrefix(b.Note, "banned the address only: ")
		}
		var g *group
		for _, x := range groups {
			if x.what == what && x.note == note {
				g = x
			}
		}
		if g == nil {
			g = &group{what: what, note: note}
			groups = append(groups, g)
		}
		g.via = append(g.via, backendName(b.Name))
	}
	parts := make([]string, 0, len(groups))
	for _, g := range groups {
		s := g.what + " via " + strings.Join(g.via, ", ")
		if g.note != "" {
			s += " (" + line(g.note) + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", and")
}

func verdictBan(e *event.Event, long bool) string {
	p := e.Ban.Prior
	s := fmt.Sprintf("Banned%s at %s", banDetail(p.Backends), clockTime(p.At, e.Time))
	if e.Followup == nil || e.Followup.Scan == nil {
		return s
	}
	sc := e.Followup.Scan
	after := p.At.Sub(sc.Last)
	switch {
	case p.At.Before(sc.First):
		s += ", before its scan"
	case long && after >= time.Minute && after < 2*time.Hour:
		s += fmt.Sprintf(", %d min after its scan", int(after.Minutes()))
	case long && after >= 2*time.Hour:
		s += fmt.Sprintf(", %dh after its scan", int(after.Hours()))
	}
	return s
}

// backendName drops what tells backends of one type apart.
func backendName(name string) string {
	for _, known := range []string{"fail2ban", "ban command"} {
		if strings.HasPrefix(name, known+" ") {
			return known
		}
	}
	return line(name)
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
