package doctor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/romeq/netmore/internal/hostnet"
)

// ACLEntry is one entry of a POSIX access ACL.
type ACLEntry struct {
	Tag  uint16
	Perm uint16
	ID   uint32
}

// POSIX ACL tags (linux/posix_acl.h).
const (
	aclUserObj  = 0x01
	aclUser     = 0x02
	aclGroupObj = 0x04
	aclGroup    = 0x08
	aclMask     = 0x10
	aclOther    = 0x20
)

// Env is everything a check may observe. Tests point Root at a fixture tree
// and replace the functions.
type Env struct {
	Root   string
	Run    func(ctx context.Context, name string, args ...string) ([]byte, error)
	Dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	Proxy  func(*http.Request) (*url.URL, error)
	UID    int
	XDP    func(iface string) (bool, error)
	ACL    func(path string) ([]ACLEntry, error)
	Getenv func(string) string
	Addrs  func() (map[string][]netip.Addr, error)
	Now    func() time.Time
	// Systemd: the host was booted with systemd (Root/run/systemd/system).
	Systemd     bool
	InContainer bool
}

// HostEnv observes the running system.
func HostEnv() *Env {
	e := &Env{
		Root:   "/",
		Run:    runCommand,
		Dial:   (&net.Dialer{}).DialContext,
		Proxy:  http.ProxyFromEnvironment,
		UID:    os.Getuid(),
		XDP:    hostnet.XDPAttached,
		ACL:    readACL,
		Getenv: os.Getenv,
		Addrs:  interfaceAddrs,
		Now:    time.Now,
	}
	_, err := os.Stat("/run/systemd/system")
	e.Systemd = err == nil
	// An application container (Docker, Podman, a Kubernetes pod) holds
	// NetMore alone, and the host's software is out of sight. A system
	// container that boots systemd (LXC on Proxmox, systemd-nspawn) runs
	// fail2ban, sshd and the rest itself: check it like a host.
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			e.InContainer = true
		}
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		e.InContainer = true
	}
	if e.Systemd {
		e.InContainer = false
	}
	return e
}

// runCommand runs a program with a timeout and returns its combined output
// (hints such as journalctl's permission notice go to stderr); a failure
// carries the last line of output.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0")
	cmd.WaitDelay = time.Second // a child left running would hold the output pipe
	out, err := cmd.CombinedOutput()
	if err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if last := strings.TrimSpace(lines[len(lines)-1]); last != "" {
			return out, fmt.Errorf("%w: %s", err, last)
		}
	}
	return out, err
}

// interfaceAddrs maps interface names to their addresses.
func interfaceAddrs() (map[string][]netip.Addr, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	m := map[string][]netip.Addr{}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					m[i.Name] = append(m[i.Name], ip.Unmap())
				}
			}
		}
	}
	return m, nil
}

// path maps an absolute host path into Root.
func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) exists(p string) bool {
	_, err := os.Stat(e.path(p))
	return err == nil
}

func (e *Env) read(p string) string {
	b, err := os.ReadFile(e.path(p))
	if err != nil {
		return ""
	}
	return string(b)
}

func (e *Env) glob(pattern string) []string {
	m, _ := filepath.Glob(e.path(pattern))
	out := make([]string, 0, len(m))
	for _, p := range m {
		rel, err := filepath.Rel(e.Root, p)
		if err == nil {
			out = append(out, "/"+filepath.ToSlash(rel))
		}
	}
	return out
}

var binDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// lookPath finds an executable under Root in the standard directories and
// $PATH, returning its host path.
func (e *Env) lookPath(name string) (string, error) {
	if strings.Contains(name, "/") {
		if st, err := os.Stat(e.path(name)); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return name, nil
		}
		return "", errors.New(name + " not found")
	}
	dirs := binDirs
	if e.Getenv != nil {
		dirs = append(append([]string{}, binDirs...), filepath.SplitList(e.Getenv("PATH"))...)
	}
	for _, d := range dirs {
		if d == "" || !filepath.IsAbs(d) {
			continue
		}
		p := filepath.Join(d, name)
		if st, err := os.Stat(e.path(p)); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New(name + " not found")
}

func (e *Env) has(name string) bool {
	_, err := e.lookPath(name)
	return err == nil
}

// run executes a command found with lookPath.
func (e *Env) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	p, err := e.lookPath(name)
	if err != nil {
		return nil, err
	}
	return e.Run(ctx, p, args...)
}
