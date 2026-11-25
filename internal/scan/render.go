package scan

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Render produces nmap-style normal output (with --reason columns) for what
// the scanner would have seen, followed by NetMore's notes.
func Render(r *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# NetMore reconstruction of a scan from %s\n", r.From())
	fmt.Fprintf(&b, "# Equivalent command: %s\n", r.Command)
	fmt.Fprintf(&b, "# %s -> %s (%ss), %d probe packets\n",
		r.Start.UTC().Format("2006-01-02 15:04:05"), r.End.UTC().Format("15:04:05 UTC"), seconds(r.End.Sub(r.Start)), r.Probes)
	b.WriteString("\n")
	up := 0
	for _, tg := range r.Targets {
		renderTarget(&b, tg)
		if tg.HostUp {
			up++
		}
		b.WriteString("\n")
	}
	if len(r.Discovery) > 0 {
		fmt.Fprintf(&b, "Host discovery: %s\n", strings.Join(r.Discovery, ", "))
	}
	if o := r.OSDetection; o != nil {
		verdict := "fingerprint incomplete"
		if len(o.Answered) >= 8 {
			verdict = "partial fingerprint; the scanner can only guess the OS"
		}
		if o.Obtained() {
			verdict = "the scanner likely identified this host's OS"
			if o.Exposed != "" {
				verdict += " (" + o.Exposed + ")"
			}
		}
		fmt.Fprintf(&b, "OS detection: %d/%d fingerprint probes answered; %s\n", len(o.Answered), len(o.Sent), verdict)
	}
	if r.VersionScan {
		probes := "banner grabs only (NULL probe)"
		if len(r.VersionProbes) > 0 {
			probes = "probes " + strings.Join(r.VersionProbes, ", ")
		}
		fmt.Fprintf(&b, "Service detection: %s\n", probes)
		disclosed := false
		for _, tg := range r.Targets {
			for _, p := range tg.Ports {
				disclosed = disclosed || p.Version != ""
			}
		}
		if !disclosed {
			b.WriteString("Service detection: attempted, but no banner or version was disclosed\n")
		}
	}
	if len(r.ScriptProbes) > 0 {
		fmt.Fprintf(&b, "NSE activity: %s\n", strings.Join(r.ScriptProbes, ", "))
	}
	if len(r.Requests) > 0 {
		fmt.Fprintf(&b, "HTTP requests: %s\n", strings.Join(limit(r.Requests, 12), ", "))
	}
	if len(r.ClientIdents) > 0 {
		fmt.Fprintf(&b, "SSH client identification: %s\n", strings.Join(limit(r.ClientIdents, 5), ", "))
	}
	if r.Timing != "" {
		fmt.Fprintf(&b, "Timing: %s\n", r.Timing)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "Note: %s\n", n)
	}
	plural := func(n int, s string) string {
		if n == 1 {
			return s
		}
		if strings.HasSuffix(s, "s") {
			return s + "es"
		}
		return s + "s"
	}
	fmt.Fprintf(&b, "Nmap done: %d IP %s (%d %s up) scanned in %s seconds\n",
		len(r.Targets), plural(len(r.Targets), "address"), up, plural(up, "host"), seconds(r.End.Sub(r.Start)))
	return b.String()
}

func limit(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return append(append([]string(nil), s[:n]...), fmt.Sprintf("... (+%d)", len(s)-n))
}

func seconds(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', 2, 64)
}

// latency formats with two significant digits, as nmap does.
func latency(d time.Duration) string {
	s := d.Seconds()
	if s <= 0 {
		return "0.0s"
	}
	dec := max(1-int(math.Floor(math.Log10(s))), 1)
	return strconv.FormatFloat(s, 'f', dec, 64) + "s"
}

func renderTarget(b *strings.Builder, tg TargetReport) {
	fmt.Fprintf(b, "Nmap scan report for %s\n", tg.Address)
	switch {
	case tg.HostUp && tg.Latency > 0:
		fmt.Fprintf(b, "Host is up (%s latency).\n", latency(tg.Latency))
	case tg.HostUp:
		b.WriteString("Host is up.\n")
	default:
		b.WriteString("Note: Host seems down to the scanner (it never received a reply).\n")
	}
	var techs []string
	seen := map[string]bool{}
	for _, t := range techOrder {
		f := t.Flag()
		for _, p := range tg.Ports {
			if p.Technique == f && !seen[f] {
				seen[f] = true
				techs = append(techs, f)
			}
		}
		for _, h := range tg.Hidden {
			if h.Technique == f && !seen[f] {
				seen[f] = true
				techs = append(techs, f)
			}
		}
	}
	tcpTechs := 0
	for _, f := range techs {
		if f != "-sU" && f != "-sO" {
			tcpTechs++
		}
	}
	if tcpTechs <= 1 && !seen["-sO"] {
		renderSection(b, tg, tg.Ports, tg.Hidden, false)
		return
	}
	for _, f := range techs {
		var ports []PortResult
		var hidden []HiddenGroup
		for _, p := range tg.Ports {
			if p.Technique == f {
				ports = append(ports, p)
			}
		}
		for _, h := range tg.Hidden {
			if h.Technique == f {
				hidden = append(hidden, h)
			}
		}
		for _, t := range techOrder {
			if t.Flag() == f {
				fmt.Fprintf(b, "-- %s (%s) --\n", t.Name(), f)
			}
		}
		renderSection(b, tg, ports, hidden, f == "-sO")
	}
}

func renderSection(b *strings.Builder, tg TargetReport, ports []PortResult, hidden []HiddenGroup, ipproto bool) {
	if len(hidden) > 0 {
		total := len(ports)
		var parts []string
		for _, h := range hidden {
			total += h.Count
			if h.Proto == "ip" {
				parts = append(parts, fmt.Sprintf("%d %s protocols (%s)", h.Count, h.State, h.Reason))
			} else {
				parts = append(parts, fmt.Sprintf("%d %s %s ports (%s)", h.Count, h.State, h.Proto, h.Reason))
			}
		}
		if len(ports) == 0 {
			fmt.Fprintf(b, "All %d scanned ports on %s are in ignored states.\n", total, tg.Address)
		}
		fmt.Fprintf(b, "Not shown: %s\n", strings.Join(parts, ", "))
	}
	if len(ports) == 0 {
		if len(hidden) == 0 {
			b.WriteString("No ports were probed.\n")
		}
		return
	}
	withVersion := false
	for _, p := range ports {
		if p.Version != "" {
			withVersion = true
		}
	}
	head := []string{"PORT", "STATE", "SERVICE", "REASON"}
	if ipproto {
		head[0] = "PROTOCOL"
	}
	if withVersion {
		head = append(head, "VERSION")
	}
	rows := [][]string{head}
	for _, p := range ports {
		first := fmt.Sprintf("%d/%s", p.Port, p.Proto)
		if ipproto {
			first = strconv.Itoa(int(p.Port))
		}
		row := []string{first, p.State, p.Service, p.Reason}
		if withVersion {
			row = append(row, p.Version)
		}
		rows = append(rows, row)
	}
	widths := make([]int, len(head))
	for _, row := range rows {
		for i, c := range row {
			widths[i] = max(widths[i], len(c))
		}
	}
	for _, row := range rows {
		var line strings.Builder
		for i, c := range row {
			if i == len(row)-1 {
				line.WriteString(c)
				break
			}
			line.WriteString(c)
			line.WriteString(strings.Repeat(" ", widths[i]-len(c)+1))
		}
		b.WriteString(strings.TrimRight(line.String(), " "))
		b.WriteString("\n")
	}
}
