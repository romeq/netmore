package event

import "time"

// PastKind is one kind of thing an address did before an event.
type PastKind string

const (
	PastScan       PastKind = "scan"
	PastSSHProbe   PastKind = "ssh_probe"
	PastSSHFailure PastKind = "ssh_failures"
	PastSSHLogin   PastKind = "ssh_login"
	// PastSSHConn: SSH connections seen in packets.
	PastSSHConn PastKind = "ssh_connection"
	PastHTTP    PastKind = "http"
	PastConn    PastKind = "connection"
	PastRefused PastKind = "refused"
	PastUDP     PastKind = "udp"
	PastBlocked PastKind = "blocked"
	PastNoReply PastKind = "no_reply"
)

// Past counts what an address did of one kind before an event.
type Past struct {
	Kind  PastKind  `json:"kind"`
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	// Tools names the tools of its scans, in the order first used.
	Tools []string `json:"tools,omitempty"`
}

// ScanSeen is an earlier scan of the host, by the event's source or by
// another address of its network.
type ScanSeen struct {
	At     time.Time `json:"at"`
	Source string    `json:"source"`
}
