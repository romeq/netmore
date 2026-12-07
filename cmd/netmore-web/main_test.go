//go:build unix

package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPasswordSources(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	file := write("file", "from-the-file\n")
	creds := filepath.Join(dir, "creds")
	if err := os.Mkdir(creds, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(creds, "password"), []byte("from-systemd\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NETMORE_WEB_PASSWORD", "from-the-env")
	t.Setenv("CREDENTIALS_DIRECTORY", creds)
	for _, c := range []struct {
		name, file, env, creds, want string
	}{
		{"the flag wins", file, "from-the-env", creds, "from-the-file"},
		{"then the variable", "", "from-the-env", creds, "from-the-env"},
		{"then the credential, line break trimmed", "", "", creds, "from-systemd"},
	} {
		t.Setenv("NETMORE_WEB_PASSWORD", c.env)
		t.Setenv("CREDENTIALS_DIRECTORY", c.creds)
		if got, err := password(c.file); err != nil || got != c.want {
			t.Errorf("%s: password() = %q, %v; want %q", c.name, got, err, c.want)
		}
	}

	// A credentials directory without the password (systemd sets it for
	// any credential) is the same as none.
	t.Setenv("NETMORE_WEB_PASSWORD", "")
	t.Setenv("CREDENTIALS_DIRECTORY", dir+"/missing")
	if _, err := password(""); err == nil || !strings.Contains(err.Error(), "no password") {
		t.Errorf("no password anywhere: %v", err)
	}
	// An unreadable credential is an error, not a fallback.
	t.Setenv("CREDENTIALS_DIRECTORY", write("not-a-dir", "x"))
	if _, err := password(""); err == nil || strings.Contains(err.Error(), "no password") {
		t.Errorf("unreadable credential: %v", err)
	}
}

func TestActivated(t *testing.T) {
	env := func(pid, fds string) func(string) string {
		return func(k string) string {
			return map[string]string{"LISTEN_PID": pid, "LISTEN_FDS": fds}[k]
		}
	}
	for _, c := range []struct {
		name     string
		getenv   func(string) string
		wantOK   bool
		wantErr  bool
		wantDesc int
	}{
		{"not activated", env("", ""), false, false, 0},
		{"meant for another process", env("41", "1"), false, false, 0},
		{"one socket", env("42", "1"), true, false, 3},
		{"no sockets", env("42", "0"), false, false, 0},
		{"garbage", env("42", "x"), false, false, 0},
		{"two sockets", env("42", "2"), false, true, 0},
	} {
		fd, ok, err := activated(c.getenv, 42)
		if ok != c.wantOK || (err != nil) != c.wantErr || fd != c.wantDesc {
			t.Errorf("%s: activated = %d, %v, %v", c.name, fd, ok, err)
		}
	}
}

func TestFileListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	// A descriptor of its own, as systemd's would be: fileListener closes it.
	fd, err := syscall.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	got, err := fileListener(fd)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	if got.Addr().String() != ln.Addr().String() {
		t.Errorf("took over %s, want %s", got.Addr(), ln.Addr())
	}
	go func() {
		if c, err := got.Accept(); err == nil {
			c.Close()
		}
	}()
	c, err := net.Dial("tcp", got.Addr().String())
	if err != nil {
		t.Fatalf("dial the taken-over socket: %v", err)
	}
	c.Close()
}
