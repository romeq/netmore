package jail

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// DumpAction is one action of a jail with its resolved parameters.
type DumpAction struct {
	Name   string
	Params map[string]string
}

// DumpJail is a jail as fail2ban would start it.
type DumpJail struct {
	Name, Backend string
	Opts          map[string]any
	LogPaths      []string
	IgnoreIP      []string
	Actions       []*DumpAction
}

func (j *DumpJail) action(name string) *DumpAction {
	for _, a := range j.Actions {
		if a.Name == name {
			return a
		}
	}
	a := &DumpAction{Name: name, Params: map[string]string{}}
	j.Actions = append(j.Actions, a)
	return a
}

// Opt returns a jail option as text ("" when unset).
func (j *DumpJail) Opt(key string) string { return str(j.Opts[key]) }

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

// ParseDump reads the configuration stream `fail2ban-client -d` prints: the
// jails fail2ban would start, after every .conf/.local override.
func ParseDump(out []byte) map[string]*DumpJail {
	jails := map[string]*DumpJail{}
	get := func(name string) *DumpJail {
		j := jails[name]
		if j == nil {
			j = &DumpJail{Name: name, Opts: map[string]any{}}
			jails[name] = j
		}
		return j
	}
	eachDumpCommand(out, func(v []any) {
		cmd, jail := str(v[0]), str(v[1])
		switch {
		case cmd == "add":
			get(jail).Backend = str(v[2])
		case cmd == "set" && len(v) >= 4:
			j := get(jail)
			switch key := str(v[2]); key {
			case "addlogpath":
				j.LogPaths = append(j.LogPaths, str(v[3]))
			case "addignoreip":
				for _, x := range v[3:] {
					j.IgnoreIP = append(j.IgnoreIP, str(x))
				}
			case "addaction":
				j.action(str(v[3]))
			case "action":
				if len(v) >= 6 {
					j.action(str(v[3])).Params[str(v[4])] = str(v[5])
				}
			default:
				j.Opts[key] = v[3]
			}
		case cmd == "multi-set" && len(v) >= 5 && str(v[2]) == "action":
			a := get(jail).action(str(v[3]))
			pairs, _ := v[4].([]any)
			for _, p := range pairs {
				if kv, ok := p.([]any); ok && len(kv) == 2 {
					a.Params[str(kv[0])] = str(kv[1])
				}
			}
		}
	})
	// Global settings ('set', 'loglevel', ...) create no jails: only names
	// that were added count.
	for n, j := range jails {
		if j.Backend == "" {
			delete(jails, n)
		}
	}
	return jails
}

// DumpGlobals returns fail2ban's server settings from the same stream
// (['set', 'dbpurgeage', '1d']) as text, by name.
func DumpGlobals(out []byte) map[string]string {
	g := map[string]string{}
	eachDumpCommand(out, func(v []any) {
		if str(v[0]) == "set" && len(v) == 3 {
			g[str(v[1])] = str(v[2])
		}
	})
	return g
}

// eachDumpCommand calls fn with every command of at least three elements in
// a `fail2ban-client -d` dump.
func eachDumpCommand(out []byte, fn func(v []any)) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "[") {
			continue
		}
		if v, err := parsePyList(line); err == nil && len(v) >= 3 {
			fn(v)
		}
	}
}
