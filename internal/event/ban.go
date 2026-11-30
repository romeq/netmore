package event

import "time"

type BanState string

const (
	BanDone    BanState = "banned"
	BanActive  BanState = "already_banned"
	BanPending BanState = "pending"
	BanSkipped BanState = "not_banned"
	BanFailed  BanState = "failed"
)

// BanOutcome is what came of banning an event's source.
type BanOutcome struct {
	State    BanState     `json:"state"`
	Reason   string       `json:"reason,omitempty"` // why not
	At       time.Time    `json:"at,omitzero"`
	Backends []BanBackend `json:"backends,omitempty"`
	// NetReason says why the source's network was not banned with it.
	NetReason string `json:"net_reason,omitempty"`
	// Prior is the latest ban from before this event.
	Prior *PriorBan `json:"prior,omitempty"`
}

// BanBackend is one backend's part in a ban.
type BanBackend struct {
	Name string `json:"name"`
	// Duration is 0 when the backend decides it.
	Duration time.Duration `json:"duration_ns,omitempty"`
	Net      string        `json:"net,omitempty"` // banned with the address
	// Note says why the backend banned only the address.
	Note   string `json:"note,omitempty"`
	Exempt string `json:"exempt,omitempty"` // the backend never bans the address
	Err    string `json:"err,omitempty"`
}

// Banned reports whether the backend banned the address.
func (b BanBackend) Banned() bool { return b.Exempt == "" && b.Err == "" }

// PriorBan is a ban NetMore issued before an event.
type PriorBan struct {
	At time.Time `json:"at"`
	// Until is when the ban ends, or zero when a backend decides that.
	Until    time.Time    `json:"until,omitzero"`
	Backends []BanBackend `json:"backends,omitempty"`
	// During: the ban came after what the event reports began.
	During bool `json:"during,omitempty"`
}

// maxAssumed is how long a ban of unknown length is taken to be in force.
const maxAssumed = 24 * time.Hour

// InForce reports whether the ban was still in force at t, as far as NetMore
// knows: a ban lifted by hand still counts.
func (p *PriorBan) InForce(t time.Time) bool {
	if p.Until.IsZero() {
		return t.Sub(p.At) < maxAssumed
	}
	return t.Before(p.Until)
}

// Expired reports whether the ban is known to have ended by t.
func (p *PriorBan) Expired(t time.Time) bool { return !p.Until.IsZero() && !t.Before(p.Until) }
