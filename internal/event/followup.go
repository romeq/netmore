package event

import "time"

// EntryKind is one kind of line on a scanner's timeline: what an address
// did after it scanned the host.
type EntryKind string

const (
	EntryScan        EntryKind = "scan"
	EntrySSHFailures EntryKind = "ssh_failures"
	EntrySSHLogin    EntryKind = "ssh_login"
	// EntrySSHProbe: a connection sshd logged that never got to a login. Shown
	// on the timeline but not counted: the packets show the connection.
	EntrySSHProbe EntryKind = "ssh_probe"
	// EntrySSHConn: an SSH connection seen in packets (this host answered
	// with an SSH banner); whether a login was attempted comes from the log.
	EntrySSHConn EntryKind = "ssh_connection"
	// EntryData: a completed TCP connection that carried client data.
	EntryData EntryKind = "data"
	// EntryConnect: a completed TCP connection that sent nothing.
	EntryConnect EntryKind = "connect"
	// EntryRefused: this host answered the SYN with a reset (closed port).
	EntryRefused    EntryKind = "refused"
	EntryUDP        EntryKind = "udp"
	EntryUDPNoReply EntryKind = "udp_no_reply"
	// EntryNoReply: a connection attempt this host never answered, e.g.
	// because the address is banned.
	EntryNoReply EntryKind = "no_reply"
	// EntryBan: NetMore banned the address. Shown on the timeline but not
	// counted as the address's own activity.
	EntryBan EntryKind = "ban"
)

// Entry is one timeline line, aggregated per kind and port between two
// verdict notifications.
type Entry struct {
	Kind     EntryKind      `json:"kind"`
	ID       string         `json:"id,omitempty"`
	First    time.Time      `json:"first"`
	Last     time.Time      `json:"last"`
	Proto    string         `json:"proto,omitempty"`
	Port     uint16         `json:"port,omitempty"`
	Count    int            `json:"count"`
	Samples  []string       `json:"samples,omitempty"`
	Users    map[string]int `json:"users,omitempty"`
	Methods  map[string]int `json:"methods,omitempty"`
	Text     string         `json:"text,omitempty"`
	Tool     string         `json:"tool,omitempty"` // of a scan
	Severity Severity       `json:"severity"`
	Blocked  bool           `json:"blocked,omitempty"`
}

// Followup is attached to scan_return, scan_verdict, scan_followup and
// ssh_failures events.
type Followup struct {
	What    string    `json:"what,omitempty"`
	Verdict string    `json:"verdict,omitempty"`
	Indexer string    `json:"indexer,omitempty"`
	ScanAt  time.Time `json:"scan_at,omitzero"`
	// Scan is the watch's first scan entry, so a restart can rebuild a watch
	// whose scan event is older than what it replays.
	Scan    *Entry  `json:"scan,omitempty"`
	First   bool    `json:"first,omitempty"`
	Entries []Entry `json:"entries,omitempty"`
}
