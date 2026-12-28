package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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

// runRoot sets up a mount dir with a run subdir and returns (mount, sub, runDir).
func runRoot(t *testing.T) (string, string, string) {
	t.Helper()
	mount := t.TempDir()
	sub := "i1"
	runDir := filepath.Join(mount, sub)
	if err := os.Mkdir(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return mount, sub, runDir
}

func TestSandboxFileToolsRoundTrip(t *testing.T) {
	mount, sub, runDir := runRoot(t)
	// Write, then Read.
	if r := callT(t, sandboxWriteTool(mount, sub), `{"file_path":"sub/a.txt","content":"line1\nline2\n"}`); r.IsError {
		t.Fatalf("write: %s", r.Flatten())
	}
	r := callT(t, sandboxReadTool(mount, sub), `{"file_path":"sub/a.txt"}`)
	if r.IsError || !strings.Contains(r.Flatten(), "line1") || !strings.Contains(r.Flatten(), "     1\t") {
		t.Errorf("read: %s", r.Flatten())
	}
	// Edit unique match.
	if r := callT(t, sandboxEditTool(mount, sub), `{"file_path":"sub/a.txt","old_string":"line1","new_string":"LINE1"}`); r.IsError {
		t.Fatalf("edit: %s", r.Flatten())
	}
	if r := callT(t, sandboxReadTool(mount, sub), `{"file_path":"sub/a.txt"}`); !strings.Contains(r.Flatten(), "LINE1") {
		t.Errorf("edit not applied: %s", r.Flatten())
	}
	// Edit non-unique fails.
	_ = os.WriteFile(filepath.Join(runDir, "dup.txt"), []byte("x x"), 0o644)
	if r := callT(t, sandboxEditTool(mount, sub), `{"file_path":"dup.txt","old_string":"x","new_string":"y"}`); !r.IsError {
		t.Errorf("non-unique edit should fail: %s", r.Flatten())
	}
	// LS.
	if r := callT(t, sandboxLSTool(mount, sub), `{"path":"sub"}`); r.IsError || !strings.Contains(r.Flatten(), "a.txt") {
		t.Errorf("ls: %s", r.Flatten())
	}
}

// Confinement: a symlink inside the run dir pointing outside is refused, ".."
// cannot escape, AND a symlinked run dir itself (swapped by the container) is
// refused because the run subdir is resolved beneath the stable mount root.
func TestSandboxFileToolsConfinement(t *testing.T) {
	mount, sub, runDir := runRoot(t)
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("TOPSECRET"), 0o644)
	if err := os.Symlink(outside, filepath.Join(runDir, "escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if r := callT(t, sandboxReadTool(mount, sub), `{"file_path":"escape"}`); !r.IsError || strings.Contains(r.Flatten(), "TOPSECRET") {
		t.Errorf("symlink escape must be refused: %s", r.Flatten())
	}
	if r := callT(t, sandboxReadTool(mount, sub), `{"file_path":"../../../etc/passwd"}`); !r.IsError {
		t.Errorf("'..' traversal must not read outside root: %s", r.Flatten())
	}

	// A container-planted FIFO must be refused (not read/blocked on) by the host.
	fifo := filepath.Join(runDir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o644); err == nil {
		if r := callT(t, sandboxReadTool(mount, sub), `{"file_path":"pipe"}`); !r.IsError {
			t.Errorf("reading a FIFO must be refused: %s", r.Flatten())
		}
	}

	// A container-planted symlink SWAP of the run dir itself must be refused.
	mount2 := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(mount2, "evilsub")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if r := callT(t, sandboxWriteTool(mount2, "evilsub"), `{"file_path":"x.txt","content":"pwned"}`); !r.IsError {
		t.Errorf("writing through a symlinked run dir must be refused: %s", r.Flatten())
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

func TestDropToolsByNameOrPrefix(t *testing.T) {
	mk := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{Name: name, Description: name, Schema: map[string]any{"type": "object"},
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return actool.Text(""), nil
			}})
	}
	tools := []actool.CoreTool{
		mk("report_finding"), mk("my_cmd_tool"), mk("mcp__browser__open"), mk("mcp__http_srv__q"), mk("Bash"),
		// capitalised-name drift aliases norma would register for a capitalised
		// server/key — must be caught case-insensitively.
		mk("MCP__BROWSER__OPEN"), mk("my_cmd_tool_UPPER"),
	}
	got := dropToolsByNameOrPrefix(tools, []string{"my_cmd_tool", "my_cmd_tool_upper"}, []string{"mcp__browser__"})
	left := map[string]bool{}
	for _, tl := range got {
		left[tl.Name()] = true
	}
	for _, gone := range []string{"my_cmd_tool", "mcp__browser__open", "MCP__BROWSER__OPEN", "my_cmd_tool_UPPER"} {
		if left[gone] {
			t.Errorf("%q should have been dropped (case-insensitive)", gone)
		}
	}
	for _, kept := range []string{"report_finding", "mcp__http_srv__q", "Bash"} {
		if !left[kept] {
			t.Errorf("%q should have been kept", kept)
		}
	}
}

func TestDropToolsByName(t *testing.T) {
	tools := []actool.CoreTool{sandboxBashTool(&mockRunner{}), sandboxReadTool(t.TempDir(), "i1")}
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
