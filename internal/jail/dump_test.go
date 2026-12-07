package jail

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestParsePyList(t *testing.T) {
	v, err := parsePyList(`['set', 'netmore', 'addfailregex', '^\\s*netmore\\[\\d+\\]: BAN <HOST>(?:\\s|$)', 1, -2.5, True, None, "it's", '\x41é', [['a', 'b\nc'], []]]`)
	if err != nil {
		t.Fatal(err)
	}
	want := []any{"set", "netmore", "addfailregex", `^\s*netmore\[\d+\]: BAN <HOST>(?:\s|$)`, int64(1), -2.5, true, nil, "it's", "Aé",
		[]any{[]any{"a", "b\nc"}, []any{}}}
	if !reflect.DeepEqual(v, want) {
		t.Errorf("got  %#v\nwant %#v", v, want)
	}
	for _, bad := range []string{"", "[", "['a'", "['a' 'b']", "'x'", "[1] x"} {
		if _, err := parsePyList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseDump(t *testing.T) {
	b, err := os.ReadFile("../doctor/testdata/f2b-dump-debian.txt")
	if err != nil {
		t.Fatal(err)
	}
	jails := ParseDump(b)
	if len(jails) != 2 || jails["sshd"] == nil {
		t.Fatalf("jails %v", jails)
	}
	j := jails["netmore"]
	if j.Backend != "polling" || j.Opt("maxretry") != "1" || j.Opt("bantime") != "1d" ||
		!reflect.DeepEqual(j.LogPaths, []string{"/var/log/netmore/bans.log"}) || len(j.Actions) != 1 {
		t.Fatalf("jail %+v", j)
	}
	a := j.Actions[0]
	if a.Name != "nftables" || a.Params["chain_hook"] != "input" || a.Params["type"] != "allports" || a.Params["blocktype"] != "reject" {
		t.Errorf("action %+v", a)
	}
	g := DumpGlobals(b)
	if g["dbpurgeage"] != "1d" || g["dbmaxmatches"] != "10" || g["loglevel"] != "INFO" || g["netmore"] != "" {
		t.Errorf("globals %v", g)
	}
	b, _ = os.ReadFile("../doctor/testdata/f2b-dump-ufw.txt")
	j = ParseDump(b)["netmore"]
	if !reflect.DeepEqual(j.IgnoreIP, []string{"127.0.0.1/8", "::1", "10.0.0.0/8"}) || j.Opt("maxretry") != "3" || j.Actions[0].Name != "ufw" {
		t.Errorf("ufw jail %+v", j)
	}
	if g := DumpGlobals(b); len(g) != 0 {
		t.Errorf("ufw dump has no globals, got %v", g)
	}
}

// fail2ban-client -d output is parsed in the running daemon, where a stack
// overflow cannot be recovered.
func TestParsePyListLimitsNesting(t *testing.T) {
	deep := strings.Repeat("[", 1<<20) + strings.Repeat("]", 1<<20)
	if _, err := parsePyList(deep); err == nil {
		t.Fatal("accepted a list nested a million deep")
	}
	ok := strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth)
	if _, err := parsePyList(ok); err != nil {
		t.Fatalf("depth %d: %v", maxDepth, err)
	}
}

func FuzzParseDump(f *testing.F) {
	if b, err := os.ReadFile("../doctor/testdata/f2b-dump-debian.txt"); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`['set', 'netmore', 'addignoreip', '192.0.2.0/24', "\\x4", '\\U0010ffff']`))
	f.Add([]byte(`['multi-set', 'netmore', 'action', 'a', [['k', 'v'], ['x']]]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, j := range ParseDump(b) {
			_ = parseIgnoreIP(j.IgnoreIP)
			_ = j.Opt("bantime")
		}
	})
}
