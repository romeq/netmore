package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadEnvFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "netmore.env")
	err := os.WriteFile(path, []byte(`# settings
NM_TG_TOKEN="123:abc"
  NM_TG_CHAT = '-100'
; comment
NM_KEEP=from-file
NM_BARE=a=b c
not a line
1NM_BAD=x
NM-BAD=x
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"NM_TG_TOKEN", "NM_TG_CHAT", "NM_BARE"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	t.Setenv("NM_KEEP", "from-shell")
	if err := LoadEnvFile(path); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"NM_TG_TOKEN": "123:abc", "NM_TG_CHAT": "-100", "NM_KEEP": "from-shell", "NM_BARE": "a=b c"} {
		if got := os.Getenv(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if _, ok := os.LookupEnv("1NM_BAD"); ok {
		t.Error("invalid key was set")
	}
}

func TestLoadEnvFileFeedsConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "netmore.yaml")
	if err := os.WriteFile(cfg, []byte("notify:\n  targets:\n    - type: telegram\n      token: ${NM_TG_TOKEN}\n      chat_id: ${NM_TG_CHAT}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(EnvFile(cfg), []byte("NM_TG_TOKEN=123:abc\nNM_TG_CHAT=42\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"NM_TG_TOKEN", "NM_TG_CHAT"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	if _, err := Load(cfg, true); err == nil {
		t.Fatal("config loaded without its secrets")
	}
	if err := LoadEnvFile(EnvFile(cfg)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfg, true); err != nil {
		t.Fatal(err)
	}
}

func TestLoadEnvFileMissing(t *testing.T) {
	if err := LoadEnvFile(filepath.Join(t.TempDir(), "netmore.env")); err != nil {
		t.Fatal(err)
	}
}

func TestLoadEnvFileRejectsWritableByOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netmore.env")
	if err := os.WriteFile(path, []byte("NM_EVIL=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o622); err != nil {
		t.Fatal(err)
	}
	if err := LoadEnvFile(path); err == nil {
		t.Fatal("loaded a file other users can write")
	}
	if _, ok := os.LookupEnv("NM_EVIL"); ok {
		t.Error("variable from a rejected file was set")
	}
	t.Setenv("NM_EVIL", "from-systemd")
	if err := LoadEnvFile(path); err != nil {
		t.Errorf("file that sets nothing new was rejected: %v", err)
	}
}
