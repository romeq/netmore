package jail

import (
	"os"
	"reflect"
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
	b, _ = os.ReadFile("../doctor/testdata/f2b-dump-ufw.txt")
	j = ParseDump(b)["netmore"]
	if !reflect.DeepEqual(j.IgnoreIP, []string{"127.0.0.1/8", "::1", "10.0.0.0/8"}) || j.Opt("maxretry") != "3" || j.Actions[0].Name != "ufw" {
		t.Errorf("ufw jail %+v", j)
	}
}
