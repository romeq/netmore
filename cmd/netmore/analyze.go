package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/capture"
	"github.com/romeq/netmore/internal/config"
	"github.com/romeq/netmore/internal/engine"
	"github.com/romeq/netmore/internal/netgroup"
	"github.com/romeq/netmore/internal/scan"
	"github.com/romeq/netmore/internal/sshmon"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, strings.Split(v, ",")...); return nil }

func cmdAnalyze(args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	var pcaps, authLogs, locals listFlag
	fs.Var(&pcaps, "r", "pcap/pcapng file to analyse (repeatable)")
	fs.Var(&authLogs, "auth-log", "sshd syslog file to analyse (repeatable)")
	fs.Var(&locals, "local", "address(es)/CIDRs of the monitored host; default: any scanned address")
	minPorts := fs.Int("min-ports", 10, "distinct ports before plain connections count as a scan")
	jsonOut := fs.Bool("json", false, "print reports as JSON lines")
	summary := fs.Bool("summary", false, "print the event summary above each reconstruction")
	threshold := fs.Int("bruteforce-threshold", 5, "SSH failures per source before reporting brute force")
	v6prefix := fs.Int("ipv6-prefix", 64, "IPv6 sources in one prefix this long count as one source (128: each address)")
	fs.Parse(args)
	if len(pcaps) == 0 && len(authLogs) == 0 {
		return errors.New("analyze needs -r <capture> and/or --auth-log <file>")
	}
	if *v6prefix < 32 || *v6prefix > 128 {
		return errors.New("--ipv6-prefix must be between 32 and 128")
	}
	pfx, err := config.ParsePrefixes(locals)
	if err != nil {
		return fmt.Errorf("--local: %w", err)
	}
	group := netgroup.Grouper{Bits: *v6prefix, Local: prefixSet(pfx).Overlaps}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for _, path := range pcaps {
		if err := analyzePcap(out, path, pfx, group, *minPorts, *jsonOut, *summary); err != nil {
			return err
		}
	}
	for _, path := range authLogs {
		if err := analyzeAuthLog(out, path, group, *threshold, *jsonOut); err != nil {
			return err
		}
	}
	return nil
}

func analyzePcap(out io.Writer, path string, locals []netip.Prefix, group netgroup.Grouper, minPorts int, jsonOut, summary bool) error {
	src, err := capture.OpenFile(path)
	if err != nil {
		return err
	}
	defer src.Close()
	var isLocal func(netip.Addr) bool
	if len(locals) > 0 {
		isLocal = prefixSet(locals).Contains
	}
	var reports []*scan.Report
	tr := scan.NewTracker(scan.Config{MinPorts: minPorts, Group: group}, isLocal, nil, func(r *scan.Report) {
		if r.Final {
			reports = append(reports, r)
		}
	})
	dec := capture.NewDecoder(src.LinkType(), 2048)
	var last time.Time
	n := 0
	for {
		data, ci, err := src.ReadPacketData()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return fmt.Errorf("%s: %w", path, err)
		}
		n++
		p, ok := dec.Decode(data, ci.Timestamp)
		if !ok {
			continue
		}
		tr.Handle(p)
		if p.Time.Sub(last) >= time.Second {
			tr.Tick(p.Time)
			last = p.Time
		}
	}
	tr.Flush()
	sort.Slice(reports, func(i, j int) bool { return reports[i].Start.Before(reports[j].Start) })
	if jsonOut {
		enc := json.NewEncoder(out)
		for _, r := range reports {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	}
	fmt.Fprintf(out, "%s: %d packets, %d scan(s) reconstructed\n\n", path, n, len(reports))
	for _, r := range reports {
		if summary {
			ev := engine.ScanEvent(r, "")
			fmt.Fprintf(out, "== [%s] %s\n%s\n\n", strings.ToUpper(ev.Severity.String()), ev.Title, ev.Summary)
		}
		fmt.Fprintln(out, r.Output)
	}
	return nil
}

func analyzeAuthLog(out io.Writer, path string, group netgroup.Grouper, threshold int, jsonOut bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, _ := f.Stat()
	now := time.Now()
	if st != nil {
		now = st.ModTime()
	}
	var findings []sshmon.Finding
	tr := sshmon.NewTracker(sshmon.Config{Threshold: threshold, Window: 10 * time.Minute, FinalCounts: true, Group: group}, func(f sshmon.Finding) {
		if f.Kind != sshmon.FindFailure {
			findings = append(findings, f)
		}
	})
	lines := 0
	if err := sshmon.ReadLines(f, 1<<20, func(l []byte) {
		if e, ok := sshmon.ParseLine(string(l), now); ok {
			lines++
			tr.Handle(e)
		}
	}); err != nil {
		return err
	}
	tr.Flush()
	if jsonOut {
		enc := json.NewEncoder(out)
		for _, f := range findings {
			if err := enc.Encode(f); err != nil {
				return err
			}
		}
		return nil
	}
	fmt.Fprintf(out, "%s: %d sshd events\n", path, lines)
	var logins, probes []sshmon.Finding
	brute := map[string]sshmon.Finding{}
	for _, f := range findings {
		switch f.Kind {
		case sshmon.FindLogin:
			logins = append(logins, f)
		case sshmon.FindBruteforce:
			if prev, ok := brute[f.Entry.Remote]; !ok || f.Failures > prev.Failures {
				brute[f.Entry.Remote] = f
			}
		case sshmon.FindProbe:
			probes = append(probes, f)
		}
	}
	fmt.Fprintf(out, "\nSuccessful logins (%d):\n", len(logins))
	for _, f := range logins {
		flag := ""
		if f.PriorFailures >= threshold {
			flag = fmt.Sprintf("  <-- after %d failures", f.PriorFailures)
		}
		fmt.Fprintf(out, "  %s  %-12s from %-39s %s%s\n", f.Entry.Time.Format("2006-01-02 15:04:05"), f.Entry.User, f.Entry.Remote, f.Entry.Method, flag)
	}
	type row struct {
		src string
		f   sshmon.Finding
	}
	var rows []row
	for k, v := range brute {
		rows = append(rows, row{k, v})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].f.Failures > rows[j].f.Failures })
	fmt.Fprintf(out, "\nBrute-force sources (%d):\n", len(rows))
	for _, r := range rows {
		fmt.Fprintf(out, "  %-39s %6d failures  users: %s\n", r.src, r.f.Failures, strings.Join(r.f.TopUsers(6), ", "))
	}
	bySrc := map[string]int{}
	for _, p := range probes {
		bySrc[p.Entry.Remote]++
	}
	fmt.Fprintf(out, "\nPre-auth probes: %d from %d sources\n\n", len(probes), len(bySrc))
	return nil
}
