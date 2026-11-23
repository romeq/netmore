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
