package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// EnvFile is the environment file that sits next to the config at path.
func EnvFile(path string) string {
	return filepath.Join(filepath.Dir(path), "netmore.env")
}

// LoadEnvFile sets the variables of path that the environment does not
// already have, so a command started by hand sees what the systemd unit's
// EnvironmentFile gives the service. Lines are KEY=VALUE, optionally quoted,
// as contrib/install/upgrade.sh reads them. A file that is missing or that
// this user cannot read is skipped.
func LoadEnvFile(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	var keys, vals []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		key, val, ok := parseEnvLine(sc.Text())
		if !ok {
			continue
		}
		if _, set := os.LookupEnv(key); !set {
			keys, vals = append(keys, key), append(vals, val)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	// Under systemd every variable is already set, so a file with loose
	// permissions (which the doctor reports) must not stop the service.
	if len(keys) == 0 {
		return nil
	}
	// The variables reach every command NetMore runs, often as root, so
	// only take them from a file no other user can change.
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s: owned by uid %d; it must belong to root or to you", path, st.Uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: writable by other users; chmod 600 it", path)
	}
	for i, k := range keys {
		if err := os.Setenv(k, vals[i]); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil
}

func parseEnvLine(line string) (key, val string, ok bool) {
	line = strings.TrimLeft(line, " \t\r\v\f")
	if line == "" || line[0] == '#' || line[0] == ';' {
		return "", "", false
	}
	key, val, ok = strings.Cut(line, "=")
	if !ok {
		return "", "", false
	}
	key = strings.TrimRight(key, " \t")
	if !validEnvKey(key) {
		return "", "", false
	}
	val = strings.TrimLeft(val, " \t")
	if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') && val[len(val)-1] == val[0] {
		val = val[1 : len(val)-1]
	}
	return key, val, true
}

func validEnvKey(k string) bool {
	if k == "" || k[0] >= '0' && k[0] <= '9' {
		return false
	}
	for _, c := range k {
		if c != '_' && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}
