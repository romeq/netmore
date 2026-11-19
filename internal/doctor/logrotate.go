package doctor

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
)

// Files logrotate skips in its include directories (its taboo list).
var logrotateTaboo = []string{".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-bak", ".dpkg-del", ".dpkg-tmp", ".rpmnew", ".rpmorig", ".rpmsave",
	".ucf-old", ".ucf-dist", ".ucf-new", ".disabled", ".bak", ".orig", ".new", ".swp", ".cfsaved", ",v", "~"}

func logrotateIgnored(name string) bool {
	for _, t := range logrotateTaboo {
		if strings.HasSuffix(name, t) {
			return true
		}
	}
	return strings.HasPrefix(name, ".")
}

// logrotatePatterns returns the log path patterns a logrotate config lists
// (the words before each "{" block, outside blocks).
func logrotatePatterns(s string) []string {
	var out []string
	depth := 0
	for _, line := range strings.Split(s, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		for _, w := range strings.Fields(strings.NewReplacer("{", " { ", "}", " } ").Replace(line)) {
			switch {
			case w == "{":
				depth++
			case w == "}":
				depth--
			case depth == 0:
				w = strings.Trim(w, `"'`)
				if strings.HasPrefix(w, "/") {
					out = append(out, w)
				}
			}
		}
	}
	return out
}

func (d *doctor) netmorePaths() []string {
	var ps []string
	if d.cfg.Store.Path != "" {
		ps = append(ps, d.cfg.Store.Path)
	}
	if d.cfg.Fail2ban.LogPath != "" && (d.cfg.Fail2ban.Enabled || d.env.exists(d.cfg.Fail2ban.LogPath)) {
		ps = append(ps, d.cfg.Fail2ban.LogPath)
	}
	return ps
}

func (d *doctor) checkLogrotate(context.Context) {
	if !d.env.exists("/etc/logrotate.conf") {
		return
	}
	files := append([]string{"/etc/logrotate.conf"}, d.env.glob("/etc/logrotate.d/*")...)
	ours := "/etc/logrotate.d/netmore"
	for _, f := range files {
		if f == ours || logrotateIgnored(filepath.Base(f)) {
			continue
		}
		for _, pat := range logrotatePatterns(d.env.read(f)) {
			for _, p := range d.netmorePaths() {
				if m, _ := filepath.Match(pat, p); m || pat == p {
					d.warn("logrotate.duplicate", fmt.Sprintf("%s also rotates %s (pattern %s), which %s rotates: logrotate stops with \"duplicate log entry\" and skips that file.", f, p, pat, ours),
						fmt.Sprintf("Remove %s from %s, or narrow the pattern; keep %s for NetMore's files.", pat, f, ours))
				}
			}
		}
	}
	if d.cfg.Store.Path != "" && !d.env.exists(ours) {
		d.info("logrotate.missing", fmt.Sprintf("%s is missing, so %s grows without limit.", ours, d.cfg.Store.Path),
			"sudo make install reinstalls it (configuration management may have removed it).")
	}
}
