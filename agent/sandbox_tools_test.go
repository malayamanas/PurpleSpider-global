package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func callT(t *testing.T, tool actool.CoreTool, args string) actool.Result {
	t.Helper()
	r, err := tool.Call(context.Background(), json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	return r
}

func TestSandboxFileToolsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	// Write, then Read.
	if r := callT(t, sandboxWriteTool(dir), `{"file_path":"sub/a.txt","content":"line1\nline2\n"}`); r.IsError {
		t.Fatalf("write: %s", r.Flatten())
	}
	r := callT(t, sandboxReadTool(dir), `{"file_path":"sub/a.txt"}`)
	if r.IsError || !strings.Contains(r.Flatten(), "line1") || !strings.Contains(r.Flatten(), "     1\t") {
		t.Errorf("read: %s", r.Flatten())
	}
	// Edit unique match.
	if r := callT(t, sandboxEditTool(dir), `{"file_path":"sub/a.txt","old_string":"line1","new_string":"LINE1"}`); r.IsError {
		t.Fatalf("edit: %s", r.Flatten())
	}
	if r := callT(t, sandboxReadTool(dir), `{"file_path":"sub/a.txt"}`); !strings.Contains(r.Flatten(), "LINE1") {
		t.Errorf("edit not applied: %s", r.Flatten())
	}
	// Edit non-unique fails.
	_ = os.WriteFile(filepath.Join(dir, "dup.txt"), []byte("x x"), 0o644)
	if r := callT(t, sandboxEditTool(dir), `{"file_path":"dup.txt","old_string":"x","new_string":"y"}`); !r.IsError {
		t.Errorf("non-unique edit should fail: %s", r.Flatten())
	}
	// LS.
	if r := callT(t, sandboxLSTool(dir), `{"path":"sub"}`); r.IsError || !strings.Contains(r.Flatten(), "a.txt") {
		t.Errorf("ls: %s", r.Flatten())
	}
}

// os.Root confinement: a symlink inside the run dir pointing outside must not be
// readable, and ".." cannot escape.
func TestSandboxFileToolsConfinement(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("TOPSECRET"), 0o644)
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if r := callT(t, sandboxReadTool(dir), `{"file_path":"escape"}`); !r.IsError || strings.Contains(r.Flatten(), "TOPSECRET") {
		t.Errorf("symlink escape must be refused: %s", r.Flatten())
	}
	// ".." is neutralised into the root namespace (not an escape, just not found).
	if r := callT(t, sandboxReadTool(dir), `{"file_path":"../../../etc/passwd"}`); !r.IsError {
		t.Errorf("'..' traversal must not read outside root: %s", r.Flatten())
	}
}

type mockRunner struct {
	out     string
	code    int
	err     error
	lastCmd string
	subdir  string
}

func (m *mockRunner) WorkSubdir() string { return m.subdir }
func (m *mockRunner) Exec(_ context.Context, command string, _ time.Duration) (string, int, bool, error) {
	m.lastCmd = command
	return m.out, m.code, false, m.err
}

func TestSandboxBashToolCdsAndReports(t *testing.T) {
	m := &mockRunner{out: "hello", code: 0, subdir: "i42"}
	r := callT(t, sandboxBashTool(m), `{"command":"echo hello"}`)
	if r.IsError || !strings.Contains(r.Flatten(), "hello") {
		t.Errorf("bash: %s", r.Flatten())
	}
	if !strings.HasPrefix(m.lastCmd, "cd 'i42' && ") {
		t.Errorf("bash should cd into the run subdir: %q", m.lastCmd)
	}
	// Non-zero exit is surfaced.
	m2 := &mockRunner{out: "boom", code: 3, subdir: "i1"}
	if r := callT(t, sandboxBashTool(m2), `{"command":"false"}`); !strings.Contains(r.Flatten(), "exit code 3") {
		t.Errorf("exit code not surfaced: %s", r.Flatten())
	}
}

func TestSandboxExecToolsExcludesHostDefaults(t *testing.T) {
	_, excl := sandboxExecTools(&mockRunner{}, t.TempDir())
	for _, want := range []string{"Bash", "Read", "Write", "Edit", "LS"} {
		found := false
		for _, e := range excl {
			if e == want {
				found = true
			}
		}
		if !found {
			t.Errorf("excludeDefaults must include %q (host tool must be dropped)", want)
		}
	}
}

func TestDropToolsByName(t *testing.T) {
	tools := []actool.CoreTool{sandboxBashTool(&mockRunner{}), sandboxReadTool(t.TempDir())}
	got := dropToolsByName(tools, "Bash")
	for _, tl := range got {
		if tl.Name() == "Bash" {
			t.Error("Bash should have been dropped")
		}
	}
	if len(got) != 1 {
		t.Errorf("want 1 tool left, got %d", len(got))
	}
}
