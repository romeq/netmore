package engine

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netmore/internal/event"
	"netmore/internal/scan"
	"netmore/internal/sshmon"
)

func TestLoginAfterScanIsCritical(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	store, err := event.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	e := New(Options{Hostname: "web1", Store: store, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), BruteThreshold: 5})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()

	src := netip.MustParseAddr("198.51.100.23")
	e.Scan(&scan.Report{ID: "s1", Final: true, Source: src, Start: time.Now(), End: time.Now(), Tool: "nmap",
		Techniques: []scan.TechniqueSummary{{Name: "TCP SYN scan", Flag: "-sS", Ports: 1000}}, Output: "Nmap scan report"})
	en, _ := sshmon.ParseMessage("Accepted password for root from 198.51.100.23 port 5000 ssh2")
	en.Time = time.Now()
	e.SSH(sshmon.Finding{Kind: sshmon.FindLogin, Entry: en})
	cancel()
	<-done
	store.Close()

	var got []*event.Event
	if err := event.ReadAll(path, time.Time{}, func(ev *event.Event) { got = append(got, ev) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("events: %d", len(got))
	}
	if got[0].Kind != event.ScanReport || got[0].Severity != event.Medium || got[0].Details != "Nmap scan report" || got[0].Scan.Output != "" {
		t.Errorf("scan event %+v", got[0])
	}
	login := got[1]
	if login.Kind != event.SSHLogin || login.Severity != event.Critical || !strings.Contains(login.Summary, "scanned the host") {
		t.Errorf("login event: severity=%s summary=%q", login.Severity, login.Summary)
	}
}
