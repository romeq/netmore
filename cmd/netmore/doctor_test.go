package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/romeq/netmore/internal/doctor"
)

func TestDoctorNotifyOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "doctor.json")
	now := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	jail := doctor.Finding{ID: "fail2ban.jail-missing", Level: doctor.Warn, Message: "jail disabled by /etc/fail2ban/jail.local"}
	net := doctor.Finding{ID: "notify.unreachable", Level: doctor.Warn, Message: "Cannot connect to https://ntfy.sh"}

	s := loadDoctorState(path)
	if got := s.due([]doctor.Finding{jail, net}, now); len(got) != 1 || got[0].ID != jail.ID {
		t.Fatalf("first run: %v (flaky findings wait for a second run)", got)
	}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	s = loadDoctorState(path) // a restart keeps what was sent
	got := s.due([]doctor.Finding{jail, net}, now.Add(time.Hour))
	if len(got) != 1 || got[0].ID != net.ID {
		t.Fatalf("second run: %v", got)
	}
	if got := s.due([]doctor.Finding{jail, net}, now.Add(2*time.Hour)); len(got) != 0 {
		t.Fatalf("unchanged findings sent again: %v", got)
	}
	other := jail
	other.Message = "jail disabled by /etc/fail2ban/jail.d/zz.local"
	if got := s.due([]doctor.Finding{other}, now.Add(3*time.Hour)); len(got) != 1 {
		t.Fatalf("a new cause of the same check must be sent: %v", got)
	}
	// A flapping network check is not re-sent each time it returns.
	s.due(nil, now.Add(4*time.Hour))
	s.due([]doctor.Finding{net}, now.Add(5*time.Hour))
	if got := s.due([]doctor.Finding{net}, now.Add(6*time.Hour)); len(got) != 0 {
		t.Fatalf("flapping finding re-sent: %v", got)
	}
	if got := s.due([]doctor.Finding{jail}, now.Add(8*24*time.Hour)); len(got) != 1 {
		t.Fatalf("persisting finding should be re-sent after a week: %v", got)
	}
}

// The state directory may belong to another user than the one saving.
func TestDoctorStateSaveDoesNotFollowSymlinks(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "doctor.json")
	if err := os.Symlink(victim, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	s := loadDoctorState(path)
	s.Notified["x"] = time.Unix(1, 0)
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("victim rewritten: %q", b)
	}
	if got := loadDoctorState(path); !got.Notified["x"].Equal(time.Unix(1, 0)) {
		t.Fatalf("state not saved: %+v", got)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".doctor-*")); len(m) != 0 {
		t.Fatalf("left behind %v", m)
	}
}
