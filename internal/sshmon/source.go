package sshmon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"
)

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
		f, info, r, buf = nf, st, bufio.NewReaderSize(nf, 64<<10), buf[:0]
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
			buf = append(buf, line...)
			if err == nil {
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
				offset, buf = 0, buf[:0]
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
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if e, ok := parseJournal(sc.Bytes()); ok {
			select {
			case out <- e:
			case <-ctx.Done():
			}
		}
	}
	scanErr := sc.Err()
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if err == nil {
		err = scanErr
	}
	return err
}

func parseJournal(b []byte) (Entry, bool) {
	var rec struct {
		Message  any    `json:"MESSAGE"`
		Realtime string `json:"__REALTIME_TIMESTAMP"`
		Host     string `json:"_HOSTNAME"`
		PID      string `json:"_PID"`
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
	e.Time = time.Now()
	if us, err := strconv.ParseInt(rec.Realtime, 10, 64); err == nil {
		e.Time = time.UnixMicro(us)
	}
	e.Host = rec.Host
	e.PID, _ = strconv.Atoi(rec.PID)
	return e, true
}
