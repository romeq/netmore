package notify

import (
	"fmt"
	"strings"

	"github.com/romeq/netmore/internal/event"
	"github.com/romeq/netmore/internal/scan"
)

const (
	compactOpenPorts = 5
	compactUsers     = 3
	factSep          = " · "
)

// CompactMessageOf is MessageOf reduced to what a phone lock screen needs:
// the title carries the event, the body only what the title lacks.
func CompactMessageOf(e *event.Event) Message {
	m := MessageOf(e)
	m.Details = ""
	m.Body = compactBody(e)
	return m
}

func compactBody(e *event.Event) string {
	switch e.Kind {
	case event.SSHLogin, event.ScanVerdict:
		return ""
	case event.ScanReport:
		var facts []string
		if e.Scan != nil && e.Scan.Ports != "" {
			facts = append(facts, "Ports: "+e.Scan.Ports, openPorts(e.Scan))
		}
		return joinFacts(append(facts, shortActions(e.Actions)))
	case event.SSHBruteforce:
		var facts []string
		if e.SSH != nil && len(e.SSH.Users) > 0 {
			users := "Users: " + strings.Join(e.SSH.TopUsers(compactUsers), ", ")
			if more := len(e.SSH.Users) - compactUsers; more > 0 {
				users += fmt.Sprintf(" (+%d more)", more)
			}
			facts = append(facts, users)
		}
		return joinFacts(append(facts, shortActions(e.Actions)))
	case event.SetupWarning:
		return e.Summary
	case event.Test:
		first, _, _ := strings.Cut(e.Summary, "\n")
		return first
	}
	return shortActions(e.Actions)
}

func openPorts(r *scan.Report) string {
	var open []string
	for _, t := range r.Targets {
		for _, p := range t.Ports {
			if p.State == "open" {
				open = append(open, strings.TrimSpace(fmt.Sprintf("%d/%s %s", p.Port, p.Proto, p.Service)))
			}
		}
	}
	if len(open) == 0 {
		return "nothing open"
	}
	shown := open[:min(len(open), compactOpenPorts)]
	out := "open: " + strings.Join(shown, ", ")
	if more := len(open) - len(shown); more > 0 {
		out += fmt.Sprintf(", +%d more", more)
	}
	return out
}

func joinFacts(facts []string) string {
	var kept []string
	for _, f := range facts {
		if f != "" {
			kept = append(kept, f)
		}
	}
	return strings.Join(kept, factSep)
}

// shortActions drops the error text after each action's first ": ", which
// is for the log, not for a notification.
func shortActions(actions []string) string {
	short := make([]string, len(actions))
	for i, a := range actions {
		short[i], _, _ = strings.Cut(a, ": ")
	}
	return strings.Join(short, ", ")
}

// headline returns the title and message for services that refuse an empty
// message: a notification with no body is sent as its title alone.
func headline(m Message) (title, body string) {
	if m.Body == "" && m.Details == "" {
		return "", m.Title
	}
	return m.Title, m.Body
}
