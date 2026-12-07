package event

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadAllRotated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	write := func(p string, ids ...string) {
		s, err := OpenStore(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ids {
			if err := s.Append(&Event{ID: id, Time: time.Now(), Kind: Test}); err != nil {
				t.Fatal(err)
			}
		}
		s.Close()
	}
	write(path, "c")
	var got []string
	read := func() {
		got = nil
		if err := ReadAllRotated(path, time.Time{}, func(e *Event) { got = append(got, e.ID) }); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if len(got) != 1 || got[0] != "c" {
		t.Fatalf("without rotated file: %v", got)
	}
	write(path+".1", "a", "b")
	read()
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("with rotated file: %v", got)
	}
	os.Remove(path)
	if err := ReadAllRotated(path, time.Time{}, func(*Event) {}); err == nil {
		t.Error("missing current file should be an error")
	}
}

func TestOriginStringIndexer(t *testing.T) {
	o := &Origin{IP: "192.0.2.1", Indexer: "Censys"}
	if got := o.String(); got != "192.0.2.1 | known indexer (Censys)" {
		t.Errorf("String() = %q", got)
	}
}

func TestSafeText(t *testing.T) {
	for in, want := range map[string]string{
		"SSH login: deploy from 203.0.113.7\n\tdetails": "SSH login: deploy from 203.0.113.7\n\tdetails",
		"a\x1b]2;owned\x07b":                            "a?]2;owned?b",
		"x\u202eexe.txt\xff":                            "x?exe.txt?",
		"Zürich":                                        "Zürich",
	} {
		if got := SafeText(in); got != want {
			t.Errorf("SafeText(%q) = %q, want %q", in, got, want)
		}
	}
}
