package doctor

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// iniFiles lists a fail2ban-style configuration in the order fail2ban reads
// it: base.conf, base.d/*.conf, base.local, base.d/*.local. Later files win.
func iniFiles(dir, base string) []string {
	glob := func(p string) []string {
		m, _ := filepath.Glob(p)
		sort.Strings(m)
		return m
	}
	var out []string
	add := func(ps ...string) {
		for _, p := range ps {
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
				out = append(out, p)
			}
		}
	}
	add(filepath.Join(dir, base+".conf"))
	add(glob(filepath.Join(dir, base+".d", "*.conf"))...)
	add(filepath.Join(dir, base+".local"))
	add(glob(filepath.Join(dir, base+".d", "*.local"))...)
	return out
}

type iniValue struct {
	File, Section, Value string
}

// iniLookup returns the last assignment of key in section across files,
// falling back to the last one in [DEFAULT]. ok is false when neither sets
// it.
func iniLookup(files []string, section, key string) (v iniValue, ok bool) {
	var inSection, inDefault *iniValue
	for _, f := range files {
		for _, a := range iniAssignments(f, key) {
			a := a
			switch {
			case strings.EqualFold(a.Section, section):
				inSection = &a
			case a.Section == "DEFAULT":
				inDefault = &a
			}
		}
	}
	if inSection != nil {
		return *inSection, true
	}
	if inDefault != nil {
		return *inDefault, true
	}
	return iniValue{}, false
}

// iniHasSection reports whether any file defines [section].
func iniHasSection(files []string, section string) bool {
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			if strings.EqualFold(strings.TrimSpace(sc.Text()), "["+section+"]") {
				fh.Close()
				return true
			}
		}
		fh.Close()
	}
	return false
}

func iniAssignments(file, key string) []iniValue {
	fh, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer fh.Close()
	var out []iniValue
	section, lastKey := "", ""
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if raw[0] == ' ' || raw[0] == '\t' {
			// Continuation of the previous value.
			if n := len(out); n > 0 && out[n-1].Section == section && out[n-1].File == file && lastKey == key {
				out[n-1].Value += "\n" + stripInlineComment(line)
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			lastKey = ""
			continue
		}
		i := strings.IndexAny(line, "=:")
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:i])
		lastKey = k
		if !strings.EqualFold(k, key) {
			continue
		}
		out = append(out, iniValue{File: file, Section: section, Value: stripInlineComment(strings.TrimSpace(line[i+1:]))})
	}
	return out
}

func stripInlineComment(v string) string {
	for _, sep := range []string{" #", "\t#", " ;", "\t;"} {
		if i := strings.Index(v, sep); i >= 0 {
			v = v[:i]
		}
	}
	return strings.TrimSpace(v)
}
