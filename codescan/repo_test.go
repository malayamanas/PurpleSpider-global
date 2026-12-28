package codescan

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// buildRepo lays out a temp repo and returns its root.
func buildRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeF := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeF(".gitignore", "*.log\nsecret.txt\nvendor/\n")
	writeF("main.go", "package main\n\nfunc login() {} // TODO auth\nfunc main() {}\n")
	writeF("app/handler.go", "package app\n// needle: sql injection here\nvar q = \"SELECT\"\n")
	writeF("app.log", "ignored log line needle\n")
	writeF("secret.txt", "API_KEY=needle\n")
	writeF("vendor/lib.go", "package vendor // needle vendored\n")
	writeF("docs/readme.md", "docs\n")
	// A binary file (contains NUL).
	if err := os.WriteFile(filepath.Join(root, "bin.dat"), []byte{'a', 0, 'b', 'c'}, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestOpenRejectsNonDir(t *testing.T) {
	root := buildRepo(t)
	if _, err := Open(filepath.Join(root, "main.go")); err == nil {
		t.Error("Open on a file should fail")
	}
	if _, err := Open(""); err == nil {
		t.Error("Open on empty path should fail")
	}
}

func TestResolveConfinement(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	// "../" is neutralised to the root namespace: resolve confines (doesn't check
	// existence), so the result must still be within root, never the real /etc/passwd.
	got, err := r.resolve("../../../etc/passwd")
	if err != nil {
		if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrEscapes) {
			t.Errorf(".. traversal: unexpected error %v", err)
		}
	} else if !within(r.Root, got) {
		t.Errorf(".. traversal escaped root: %q", got)
	}
	// A symlink pointing outside the root must be refused.
	outside := filepath.Join(t.TempDir(), "target.txt")
	if err := os.WriteFile(outside, []byte("secret outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(r.Root, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := r.resolve("escape"); !errors.Is(err, ErrEscapes) {
		t.Errorf("symlink escape: got %v, want ErrEscapes", err)
	}
	// A normal in-root file resolves.
	if _, err := r.resolve("main.go"); err != nil {
		t.Errorf("main.go should resolve: %v", err)
	}
}

func TestReadFile(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	// Whole small file.
	res, err := r.ReadFile("main.go", 0, 0)
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	if !strings.Contains(res.Content, "func login()") || res.Start != 1 {
		t.Errorf("unexpected content: %+v", res)
	}
	// Line range.
	res, err = r.ReadFile("main.go", 3, 3)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(res.Content) != "func login() {} // TODO auth" {
		t.Errorf("line-range content = %q", res.Content)
	}
	// Ignored, binary, missing.
	if _, err := r.ReadFile("app.log", 0, 0); !errors.Is(err, ErrIgnored) {
		t.Errorf("app.log: got %v, want ErrIgnored", err)
	}
	if _, err := r.ReadFile("secret.txt", 0, 0); !errors.Is(err, ErrIgnored) {
		t.Errorf("secret.txt: got %v, want ErrIgnored", err)
	}
	if _, err := r.ReadFile("bin.dat", 0, 0); !errors.Is(err, ErrBinary) {
		t.Errorf("bin.dat: got %v, want ErrBinary", err)
	}
	if _, err := r.ReadFile("nope.go", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("nope.go: got %v, want ErrNotFound", err)
	}
}

func TestSearchHonoursIgnoreAndBinary(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Search(SearchOptions{Query: "needle"})
	if err != nil {
		t.Fatal(err)
	}
	gotPaths := map[string]bool{}
	for _, h := range res.Hits {
		gotPaths[h.Path] = true
	}
	// app/handler.go matches; app.log, secret.txt, vendor/ are ignored; bin.dat is binary.
	if !gotPaths["app/handler.go"] {
		t.Errorf("expected hit in app/handler.go, got %v", gotPaths)
	}
	for _, bad := range []string{"app.log", "secret.txt", "vendor/lib.go"} {
		if gotPaths[bad] {
			t.Errorf("ignored file %q must not be searched", bad)
		}
	}
}

func TestSearchPathGlobAndRegex(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Search(SearchOptions{Query: `func \w+\(`, Regex: true, PathGlob: "*.go"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) == 0 {
		t.Fatal("regex search found nothing")
	}
	for _, h := range res.Hits {
		if !strings.HasSuffix(h.Path, ".go") {
			t.Errorf("path_glob *.go leaked %q", h.Path)
		}
	}
}

// A symlink inside the repo that points outside must never be read by Search —
// WalkDir does not descend symlinked dirs, and we skip symlink files so os.ReadFile
// cannot follow one out of the tree.
func TestSearchDoesNotFollowSymlinkEscape(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside-secret.txt")
	if err := os.WriteFile(outside, []byte("TOPSECRET needle outside the repo"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(r.Root, "linked.go")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	res, err := r.Search(SearchOptions{Query: "TOPSECRET"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 0 {
		t.Errorf("Search followed a symlink out of the repo: %+v", res.Hits)
	}
}

func TestReadFileRejectsGitDirAndSymlink(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	// Create a .git/config with a credentialed remote; reading it must be refused.
	if err := os.MkdirAll(filepath.Join(r.Root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.Root, ".git", "config"), []byte("url = https://user:pw@host/r.git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadFile(".git/config", 0, 0); !errors.Is(err, ErrIgnored) {
		t.Errorf(".git/config read: got %v, want ErrIgnored", err)
	}
	// A symlink file is not a regular file → refused.
	outside := filepath.Join(t.TempDir(), "t.txt")
	_ = os.WriteFile(outside, []byte("x"), 0o644)
	if err := os.Symlink(outside, filepath.Join(r.Root, "slink.go")); err == nil {
		// Refused either as an escape (target outside root) or as non-regular.
		if _, err := r.ReadFile("slink.go", 0, 0); err == nil {
			t.Error("symlink read must be refused")
		}
	}
}

// An in-root symlinked directory that redirects to .git or an ignored tree must
// not let a read slip past the lexical .git/ignore checks.
func TestReadFileRejectsSymlinkedDirRedirect(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(r.Root, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(r.Root, ".git", "config"), []byte("secret remote"), 0o644)
	if err := os.Symlink(filepath.Join(r.Root, ".git"), filepath.Join(r.Root, "sneaky")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := r.ReadFile("sneaky/config", 0, 0); err == nil {
		t.Error("read via symlinked dir to .git must be refused")
	}
	// Symlink to an ignored directory must likewise be refused.
	_ = os.Symlink(filepath.Join(r.Root, "vendor"), filepath.Join(r.Root, "vlink"))
	if _, err := r.ReadFile("vlink/lib.go", 0, 0); err == nil {
		t.Error("read via symlinked dir to an ignored tree must be refused")
	}
}

func TestOpenFailsClosedOnBadIgnoreFile(t *testing.T) {
	root := t.TempDir()
	// A .gitignore that is a directory (not a regular file) must make Open fail,
	// rather than silently proceeding with no rules (fail-open).
	if err := os.MkdirAll(filepath.Join(root, ".gitignore"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Error("Open must fail when an ignore file exists but is not a regular file")
	}
}

// An inverted line range (end before start) must error, not panic on lines[a:b].
func TestReadFileInvertedRange(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadFile("main.go", 3, 1); err == nil {
		t.Error("inverted range (start=3,end=1) must return an error, not panic")
	}
}

func TestReadFileHonoursAncestorIgnore(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	// vendor/ is ignored; a file under it must be refused even when addressed
	// directly (the walk prunes it, but ReadFile must too).
	if _, err := r.ReadFile("vendor/lib.go", 0, 0); !errors.Is(err, ErrIgnored) {
		t.Errorf("vendor/lib.go: got %v, want ErrIgnored", err)
	}
}

func TestSearchMaxHitsTruncates(t *testing.T) {
	r, err := Open(buildRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Search(SearchOptions{Query: "package", MaxHits: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || !res.Truncated {
		t.Errorf("want 1 hit + truncated, got %d hits truncated=%v", len(res.Hits), res.Truncated)
	}
}
