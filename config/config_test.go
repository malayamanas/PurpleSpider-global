package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("PurpleSpider_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("PurpleSpider_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("PurpleSpider_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("PurpleSpider_PG_DSN", "")
	t.Setenv("PurpleSpider_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("PurpleSpider_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

// TestKeyDirEnvOverride verifies that PurpleSpider_KEY_DIR relocates the JWT key
// directory (so containers can keep it on a volume outside the browsable data
// dir) and that the directory is created owner-only.
func TestKeyDirEnvOverride(t *testing.T) {
	want := filepath.Join(t.TempDir(), "keys")
	t.Setenv("PurpleSpider_KEY_DIR", want)
	if got := KeyDir(); got != want {
		t.Fatalf("KeyDir() = %q, want %q", got, want)
	}
	fi, err := os.Stat(want)
	if err != nil || !fi.IsDir() {
		t.Fatalf("KeyDir did not create %q: %v", want, err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Errorf("KeyDir perm = %o, want 700", perm)
	}

	t.Setenv("PurpleSpider_KEY_DIR", "  ")
	if got := KeyDir(); got != BaseDir() {
		t.Fatalf("KeyDir() with blank env = %q, want BaseDir() %q", got, BaseDir())
	}
}
