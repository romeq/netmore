package sshmon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// maxLine bounds one log line; syslog daemons cut messages far shorter, so
// anything longer is not sshd's and is skipped rather than buffered.
const maxLine = 64 << 10

// FollowFile tails path like `tail -F`: it survives rotation (new inode) and
// truncation, and waits for the file to appear. With fromStart=false it
// begins at the current end so old history is not replayed.
func FollowFile(ctx context.Context, path string, fromStart bool, out chan<- Entry) error {
	const poll = 500 * time.Millisecond
	var (
		f      *os.File
		info   os.FileInfo
		r      *bufio.Reader
		offset int64
		buf    []byte
		long   bool // inside a line longer than maxLine, which is skipped
		first  = true
	)
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	open := func(seekEnd bool) bool {
		nf, err := os.Open(path)
		if err != nil {
			return false
		}
		st, err := nf.Stat()
		if err != nil {
			nf.Close()
			return false
		}
		offset = 0
		if seekEnd {
			if offset, err = nf.Seek(0, io.SeekEnd); err != nil {
				nf.Close()
				return false
			}
		}
		if f != nil {
			f.Close()
		}
		f, info, r, buf, long = nf, st, bufio.NewReaderSize(nf, 64<<10), buf[:0], false
		return true
	}
	for {
		if f == nil {
			if !open(first && !fromStart) {
				first = false
				if !sleep(ctx, poll) {
					return nil
				}
				continue
			}
			first = false
		}
		for {
			line, err := r.ReadSlice('\n')
			offset += int64(len(line))
			if !long {
				buf = append(buf, line...)
			}
			if len(buf) > maxLine {
				buf, long = buf[:0], true
			}
			if err == nil {
				if long {
					long = false
					continue
				}
				if e, ok := ParseLine(string(buf), time.Now()); ok {
					select {
					case out <- e:
					case <-ctx.Done():
						return nil
					}
				}
				buf = buf[:0]
				continue
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if !errors.Is(err, io.EOF) {
				return err
			}
			break
		}
		if !sleep(ctx, poll) {
			return nil
		}
		st, err := os.Stat(path)
		switch {
		case err != nil:
		case !os.SameFile(info, st):
			open(false)
		case st.Size() < offset:
			if _, err := f.Seek(0, io.SeekStart); err == nil {
				offset, buf, long = 0, buf[:0], false
				r.Reset(f)
			}
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// FollowJournal streams sshd messages from journald via journalctl, for
// systems without /var/log/auth.log.
func FollowJournal(ctx context.Context, journalctl string, out chan<- Entry) error {
	if journalctl == "" {
		journalctl = "journalctl"
	}
	cmd := exec.CommandContext(ctx, journalctl, "-f", "-n", "0", "-o", "json",
		"SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sshd-auth")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Any local user can log an entry with a thousand fields as sshd; one
	// line past the limit must not stop the follower (bufio.Scanner would).
	readErr := ReadLines(stdout, 1<<20, func(line []byte) {
		if e, ok := parseJournal(line); ok {
			select {
			case out <- e:
			case <-ctx.Done():
			}
		}
	})
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if err == nil {
		err = readErr
	}
	return err
}

// ReadLines calls fn with each line of r, without its line ending, and skips
// lines longer than max instead of failing on them.
func ReadLines(r io.Reader, max int, fn func([]byte)) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var buf []byte
	long := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !long {
			buf = append(buf, chunk...)
		}
		if len(buf) > max {
			buf, long = buf[:0], true
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err != nil && !errors.Is(err, io.EOF):
			return err
		}
		if !long && len(buf) > 0 {
			fn(bytes.TrimRight(buf, "\r\n"))
		}
		if err != nil {
			return nil
		}
		buf, long = buf[:0], false
	}
}

func parseJournal(b []byte) (Entry, bool) {
	var rec struct {
		Message  any    `json:"MESSAGE"`
		Realtime string `json:"__REALTIME_TIMESTAMP"`
		Host     string `json:"_HOSTNAME"`
		PID      string `json:"_PID"`
		UID      any    `json:"_UID"`
	}
	if json.Unmarshal(b, &rec) != nil {
		return Entry{}, false
	}
	msg, ok := rec.Message.(string)
	if !ok {
		return Entry{}, false
	}
	e, ok := ParseMessage(msg)
	if !ok {
		return Entry{}, false
	}
	// Any local user can log as sshd (logger -t sshd), but journald takes
	// _UID from the sender's kernel credentials. sshd logs authentication as
	// root; only the logout line comes from the session process, which runs
	// as the user.
	if uid, _ := rec.UID.(string); uid != "0" && e.Type != Logout {
		return Entry{}, false
	}
	e.Time = time.Now()
	if us, err := strconv.ParseInt(rec.Realtime, 10, 64); err == nil {
		e.Time = time.UnixMicro(us)
	}
	e.Host = rec.Host
	e.PID, _ = strconv.Atoi(rec.PID)
	return e, true
}
