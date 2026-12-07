// Command netmore-web serves a read-only view of NetMore's event store over
// HTTP (see internal/web). It needs no privileges, only read access to the
// store, and makes no outbound connections. docker-compose.frontend.yml runs
// it next to the NetMore container; `make install-web` runs it under systemd,
// which hands it the listening socket and the password.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/romeq/netmore/internal/web"
)

var version = "dev"

const usage = `netmore-web - read-only web view of NetMore's events

Usage:
  NETMORE_WEB_PASSWORD=... netmore-web [-listen 127.0.0.1:9180] [-store /var/lib/netmore/events.jsonl]
  netmore-web -password-file /run/secrets/netmore-web [flags]

Every request needs the password (HTTP basic auth, any user name). It is
plain HTTP: reach it through an SSH tunnel, or put a TLS reverse proxy in
front of it.

Under systemd it serves on the socket systemd passes (socket activation),
ignoring -listen, and without the flag or the variable reads the password
from the credential named password (LoadCredential=).

Flags:
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "netmore-web:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("netmore-web", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	listen := fs.String("listen", "127.0.0.1:9180", "address to serve on")
	store := fs.String("store", "/var/lib/netmore/events.jsonl", "NetMore's event store (store.path)")
	pwFile := fs.String("password-file", "", "read the password from this file instead of $NETMORE_WEB_PASSWORD or the systemd credential")
	idle := fs.Duration("session-idle", web.DefaultSessionIdle, "detection.session_idle of the NetMore that writes the store")
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Parse(args)
	if *showVersion {
		fmt.Println("netmore-web", version)
		return nil
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return errors.New("unexpected arguments")
	}
	pw, err := password(*pwFile)
	if err != nil {
		return err
	}
	// Refuse to start rather than serve 500s when the store cannot be read
	// (a missing store is fine: NetMore has not written an event yet).
	if f, err := os.Open(*store); err == nil {
		f.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	h, err := web.New(web.Config{Store: *store, Password: pw, SessionIdle: *idle, Version: version, Logger: log})
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	ln, err := listener(*listen)
	if err != nil {
		return err
	}
	log.Info("serving", "addr", ln.Addr().String(), "store", *store, "version", version)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}

// password reads the password from file, from $NETMORE_WEB_PASSWORD, or
// from the systemd credential named password, in that order. A file's final
// line break is not part of it.
func password(file string) (string, error) {
	if file != "" {
		return readPassword(file)
	}
	if p := os.Getenv("NETMORE_WEB_PASSWORD"); p != "" {
		return p, nil
	}
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		p, err := readPassword(filepath.Join(dir, "password"))
		if !errors.Is(err, os.ErrNotExist) {
			return p, err
		}
	}
	return "", errors.New("no password: set NETMORE_WEB_PASSWORD or -password-file (openssl rand -base64 24 makes one)")
}

func readPassword(file string) (string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// listener returns the socket systemd passed, or listens on addr.
func listener(addr string) (net.Listener, error) {
	fd, ok, err := activated(os.Getenv, os.Getpid())
	if err != nil {
		return nil, err
	}
	if !ok {
		return net.Listen("tcp", addr)
	}
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		os.Unsetenv(v)
	}
	return fileListener(fd)
}

// listenFDsStart is the first descriptor systemd passes (SD_LISTEN_FDS_START).
const listenFDsStart = 3

// activated reports the descriptor of the one socket systemd passed this
// process, following sd_listen_fds(3): LISTEN_PID names the process, so a
// child that inherits the variables does not take the socket.
func activated(getenv func(string) string, pid int) (fd int, ok bool, err error) {
	if getenv("LISTEN_PID") != strconv.Itoa(pid) {
		return 0, false, nil
	}
	n, err := strconv.Atoi(getenv("LISTEN_FDS"))
	switch {
	case err != nil || n < 1:
		return 0, false, nil
	case n > 1:
		return 0, false, fmt.Errorf("systemd passed %d sockets; netmore-web serves one (one ListenStream= in netmore-web.socket)", n)
	}
	return listenFDsStart, true, nil
}

// fileListener takes over a listening socket by its descriptor.
func fileListener(fd int) (net.Listener, error) {
	f := os.NewFile(uintptr(fd), "systemd socket")
	if f == nil {
		return nil, fmt.Errorf("descriptor %d is not open", fd)
	}
	defer f.Close() // FileListener has its own copy
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("the socket systemd passed: %w", err)
	}
	return ln, nil
}
