package main

import (
	"strings"
	"testing"

	"github.com/romeq/netmore/internal/notify"
)

func TestTestEventShowsAScanReport(t *testing.T) {
	ev := testEvent("web1")
	short, long := notify.CompactMessageOf(ev), notify.MessageOf(ev)
	if short.Title != "[HIGH] web1: test notification" || short.Body != "If you can read this, notifications work." {
		t.Errorf("%q %q", short.Title, short.Body)
	}
	for _, want := range []string{"scanned 1000 ports, 3 open", "• 22/tcp  OpenSSH", "• 997 others closed", "From 198.51.100.23", "Previously"} {
		if !strings.Contains(long.Body, want) {
			t.Errorf("no %q in %s", want, long.Body)
		}
	}
	if long.Details == "" {
		t.Error("no reconstruction for webhooks")
	}
}
