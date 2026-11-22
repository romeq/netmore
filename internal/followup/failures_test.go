package followup

import (
	"testing"
	"time"
)

func TestFailuresRollup(t *testing.T) {
	f := NewFailures(10 * time.Minute)
	for i := range 3 {
		f.Add(scanner, FailureEntry(t0.Add(time.Duration(i)*time.Minute), "root", "password", 1))
	}
	if got := f.Tick(t0.Add(11 * time.Minute)); len(got) != 0 {
		t.Fatalf("flushed early: %+v", got)
	}
	got := f.Tick(t0.Add(12 * time.Minute))
	if len(got) != 1 || got[0].Addr != scanner || got[0].Entry.Count != 3 || got[0].Entry.Users["root"] != 3 {
		t.Fatalf("roll-up = %+v", got)
	}
	if got := f.Tick(t0.Add(time.Hour)); len(got) != 0 {
		t.Errorf("flushed twice: %+v", got)
	}
	f.Add(scanner, FailureEntry(t0.Add(2*time.Hour), "admin", "", 1))
	if d := f.Drain(); len(d) != 1 || d[0].Entry.Users["admin"] != 1 {
		t.Errorf("drain = %+v", d)
	}
}
