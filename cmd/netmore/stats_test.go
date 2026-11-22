package main

import "testing"

func TestTermSafe(t *testing.T) {
	for in, want := range map[string]string{
		"SSH login: deploy from 203.0.113.7\n\tdetails": "SSH login: deploy from 203.0.113.7\n\tdetails",
		"a\x1b]2;owned\x07b":                            "a?]2;owned?b",
		"x‮exe.txt\xff":                                 "x?exe.txt?",
		"Zürich":                                        "Zürich",
	} {
		if got := termSafe(in); got != want {
			t.Errorf("termSafe(%q) = %q, want %q", in, got, want)
		}
	}
}
