package main

import (
	"path/filepath"
	"testing"
	"time"

	"netmore/internal/doctor"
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
	s.save()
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
