package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// P3b step 3: when a task's containerized-exec sandbox is active, the worker's
// host exec/file tools are swapped for contained ones:
//   - Bash runs inside the per-task container (egress-contained) via SandboxRunner.
//   - Read/Write/Edit/LS stay host-side but are confined to the run directory with
//     os.Root, so a container-planted symlink in the (bind-mounted, shared) workdir
//     cannot redirect a host file op out of the tree.
// The tools keep norma's names/schemas, so the PreToolUse action-review and the
// wrap-up settlement (which key on the tool name "Bash") still apply unchanged.

// SandboxRunner executes one shell command inside a task's sandbox container.
type SandboxRunner interface {
	// Exec runs command and returns combined output, the exit code, whether output
	// was truncated, and an error only if the exec itself could not be performed.
	Exec(ctx context.Context, command string, timeout time.Duration) (string, int, bool, error)
	// WorkSubdir is the path, relative to the container's mounted workdir, that the
	// run should cd into before executing (the per-intent run directory).
	WorkSubdir() string
}

// SandboxExcludeHostTools, when set by the server, returns the tool names and
// name-prefixes to drop from the worker in sandbox mode because they execute on
// the HOST and have no contained implementation: custom command/script/shell
// tools (exact names) and stdio-transport MCP servers (prefix mcp__<server>__).
// Dropping them closes the exec-bypass; the agent simply does not get them while
// sandbox_exec is on.
var SandboxExcludeHostTools func(ctx context.Context) (names []string, prefixes []string, err error)

// SandboxFor, when set by the server, returns the SandboxRunner for the current
// run's task if containerized exec is active for it, or nil otherwise. Mirrors the
// ToolAugment seam: assembly passes only (ctx, agentKey); the task id rides on ctx.
var SandboxFor func(ctx context.Context, agentKey string) SandboxRunner

// sandboxExecTools returns the contained tool set (Bash + file tools) plus the
// names of default tools they replace, for a run whose host directory is runDir
// and whose sandbox is runner. The file tools confine to runDir by opening the
// STABLE mount point (its parent, tasks/<taskID>, which the container cannot
// replace from inside) and resolving the run subdir beneath it — so a
// container-planted symlink swap of the run dir cannot redirect a host file op.
func sandboxExecTools(runner SandboxRunner, runDir string) (tools []actool.CoreTool, excludeDefaults []string) {
	mountDir := filepath.Dir(runDir)
	sub := filepath.Base(runDir)
	tools = []actool.CoreTool{
		sandboxBashTool(runner),
		sandboxReadTool(mountDir, sub),
		sandboxWriteTool(mountDir, sub),
		sandboxEditTool(mountDir, sub),
		sandboxLSTool(mountDir, sub),
	}
	// Drop every host exec/file default — the agent gets only the contained ones.
	excludeDefaults = []string{"Bash", "Read", "Write", "Edit", "LS", "MultiEdit", "Glob", "Grep"}
	return tools, excludeDefaults
}

// dropToolsByName returns tools with any whose Name() is in drop removed. Used to
// strip host interactive-shell tools (shell_open/shell_close) in sandbox mode.
func dropToolsByName(tools []actool.CoreTool, drop ...string) []actool.CoreTool {
	return dropToolsByNameOrPrefix(tools, drop, nil)
}

// dropToolsByNameOrPrefix removes tools whose Name() is in names or starts with
// any of prefixes. Used in sandbox mode to drop host-executing tools (custom
// command/script/shell by exact name; stdio MCP by mcp__<server>__ prefix).
// Matching is case-insensitive so the lowercase/UPPER drift aliases norma
// registers for a capitalised tool name (see addToolAliases) are dropped too.
func dropToolsByNameOrPrefix(tools []actool.CoreTool, names, prefixes []string) []actool.CoreTool {
	bad := make(map[string]bool, len(names))
	for _, n := range names {
		bad[strings.ToLower(n)] = true
	}
	lowPrefixes := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if p != "" {
			lowPrefixes = append(lowPrefixes, strings.ToLower(p))
		}
	}
	out := tools[:0:0]
	for _, t := range tools {
		n := strings.ToLower(t.Name())
		if bad[n] {
			continue
		}
		drop := false
		for _, p := range lowPrefixes {
			if strings.HasPrefix(n, p) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, t)
		}
	}
	return out
}

const sandboxBashTimeout = 120 * time.Second

func sandboxBashTool(runner SandboxRunner) actool.CoreTool {
	return writeTool("Bash",
		"Run a shell command inside this task's isolated sandbox container. The container has no direct network egress — all outbound traffic is forced through the task's scope proxy — and runs as a non-root, capability-dropped user. The working directory is this run's directory.",
		map[string]any{
			"type":       "object",
			"properties": map[string]any{"command": map[string]any{"type": "string", "description": "the shell command to run"}},
			"required":   []string{"command"},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Command string `json:"command"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Command) == "" {
				return actool.Errorf("command is required"), nil
			}
			// cd into the run's subdir (relative to the container mount) first.
			full := a.Command
			if sub := runner.WorkSubdir(); sub != "" {
				full = "cd " + shellQuote(sub) + " && " + a.Command
			}
			out, code, truncated, err := runner.Exec(ctx, full, sandboxBashTimeout)
			if err != nil {
				return actool.Errorf("sandbox exec: " + err.Error()), nil
			}
			if truncated {
				out += "\n[output truncated]"
			}
			if code != 0 {
				out += fmt.Sprintf("\n[exit code %d]", code)
			}
			return actool.Text(out), nil
		})
}

// --- os.Root-confined host file tools ---

// openRunRoot returns an *os.Root confined to the run directory, resolved safely
// beneath the stable mount point. mountDir (tasks/<taskID>) is the bind-mount
// point the container cannot replace from inside; sub (i<intentID>) is resolved
// under it with os.Root semantics, so a symlinked sub is refused. The returned
// root's fd defeats any later swap race.
func openRunRoot(mountDir, sub string) (*os.Root, error) {
	if strings.TrimSpace(mountDir) == "" || strings.TrimSpace(sub) == "" {
		return nil, errors.New("no run directory")
	}
	mount, err := os.OpenRoot(mountDir)
	if err != nil {
		return nil, err
	}
	defer mount.Close()
	return mount.OpenRoot(sub)
}

// openRegular opens name (relative to root) for reading without blocking and
// refuses anything that is not a regular file — so a container-planted FIFO,
// device or socket in the shared workspace cannot hang or misbehave a host read.
func openRegular(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}

// openRegularForWrite opens name for writing (creating when create) without
// blocking, and validates the OPENED DESCRIPTOR is a regular file — closing the
// TOCTOU window a prior path stat would leave. It does NOT truncate; the caller
// truncates through the returned fd after the check.
func openRegularForWrite(root *os.Root, name string, create bool) (*os.File, error) {
	flag := os.O_WRONLY | syscall.O_NONBLOCK
	if create {
		flag |= os.O_CREATE
	}
	f, err := root.OpenFile(name, flag, 0o644)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}

// relWithin maps an agent-supplied path to a clean path relative to the run root.
// Absolute paths and .. are neutralised into the root's namespace.
func relWithin(p string) string {
	p = filepath.ToSlash(strings.TrimSpace(p))
	return strings.TrimPrefix(filepath.Clean("/"+p), "/")
}

const maxSandboxReadLines = 2000

func sandboxReadTool(mountDir, sub string) actool.CoreTool {
	return readTool("Read",
		"Read a file in this run's directory (confined: paths cannot escape the run directory, symlinks out are refused). Output is line-numbered.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path": map[string]any{"type": "string", "description": "path within the run directory"},
				"offset":    map[string]any{"type": "integer", "description": "1-based first line (default 1)"},
				"limit":     map[string]any{"type": "integer", "description": "max lines (default 2000)"},
			},
			"required": []string{"file_path"},
		},
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FilePath string `json:"file_path"`
				Offset   int    `json:"offset"`
				Limit    int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			root, err := openRunRoot(mountDir, sub)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer root.Close()
			f, err := openRegular(root, relWithin(a.FilePath))
			if err != nil {
				return actool.Errorf("read: " + err.Error()), nil
			}
			defer f.Close()
			start := a.Offset
			if start < 1 {
				start = 1
			}
			limit := a.Limit
			if limit <= 0 || limit > maxSandboxReadLines {
				limit = maxSandboxReadLines
			}
			var b strings.Builder
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
			ln := 0
			shown := 0
			for sc.Scan() {
				ln++
				if ln < start {
					continue
				}
				if shown >= limit {
					b.WriteString("[truncated]\n")
					break
				}
				fmt.Fprintf(&b, "%6d\t%s\n", ln, sc.Text())
				shown++
			}
			if shown == 0 {
				return actool.Text("(empty or past end of file)"), nil
			}
			return actool.Text(b.String()), nil
		})
}

func sandboxWriteTool(mountDir, sub string) actool.CoreTool {
	return writeTool("Write",
		"Write (create or overwrite) a file in this run's directory (confined to the run directory).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path": map[string]any{"type": "string", "description": "path within the run directory"},
				"content":   map[string]any{"type": "string", "description": "file content"},
			},
			"required": []string{"file_path", "content"},
		},
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FilePath string `json:"file_path"`
				Content  string `json:"content"`
			}
			_ = json.Unmarshal(in, &a)
			root, err := openRunRoot(mountDir, sub)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer root.Close()
			rel := relWithin(a.FilePath)
			if dir := filepath.Dir(rel); dir != "." && dir != "" {
				_ = root.MkdirAll(dir, 0o755)
			}
			// Validate the opened descriptor (not a prior path stat) is a regular
			// file, then truncate+write through that same fd — no TOCTOU window and
			// no block on a container-planted FIFO/device.
			f, err := openRegularForWrite(root, rel, true)
			if err != nil {
				return actool.Errorf("write: " + err.Error()), nil
			}
			defer f.Close()
			if err := f.Truncate(0); err != nil {
				return actool.Errorf("write: " + err.Error()), nil
			}
			if _, err := io.WriteString(f, a.Content); err != nil {
				return actool.Errorf("write: " + err.Error()), nil
			}
			return actool.Text("wrote " + rel), nil
		})
}

func sandboxEditTool(mountDir, sub string) actool.CoreTool {
	return writeTool("Edit",
		"Replace an exact, unique string in a file in this run's directory (confined). old_string must occur exactly once.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path":  map[string]any{"type": "string"},
				"old_string": map[string]any{"type": "string"},
				"new_string": map[string]any{"type": "string"},
			},
			"required": []string{"file_path", "old_string", "new_string"},
		},
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FilePath  string `json:"file_path"`
				OldString string `json:"old_string"`
				NewString string `json:"new_string"`
			}
			_ = json.Unmarshal(in, &a)
			root, err := openRunRoot(mountDir, sub)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer root.Close()
			rel := relWithin(a.FilePath)
			// One O_RDWR descriptor for both the read and the rewrite, validated as a
			// regular file — so the file cannot be swapped for a FIFO/device or a
			// different target between reading and writing (TOCTOU).
			f, err := root.OpenFile(rel, os.O_RDWR|syscall.O_NONBLOCK, 0)
			if err != nil {
				return actool.Errorf("edit: " + err.Error()), nil
			}
			defer f.Close()
			if fi, statErr := f.Stat(); statErr != nil || !fi.Mode().IsRegular() {
				return actool.Errorf("edit: not a regular file"), nil
			}
			data, err := io.ReadAll(io.LimitReader(f, 8<<20))
			if err != nil {
				return actool.Errorf("edit: " + err.Error()), nil
			}
			s := string(data)
			if n := strings.Count(s, a.OldString); n != 1 {
				return actool.Errorf(fmt.Sprintf("edit: old_string must occur exactly once (found %d)", n)), nil
			}
			out := strings.Replace(s, a.OldString, a.NewString, 1)
			if err := f.Truncate(0); err != nil {
				return actool.Errorf("edit: " + err.Error()), nil
			}
			if _, err := f.Seek(0, 0); err != nil {
				return actool.Errorf("edit: " + err.Error()), nil
			}
			if _, err := io.WriteString(f, out); err != nil {
				return actool.Errorf("edit: " + err.Error()), nil
			}
			return actool.Text("edited " + rel), nil
		})
}

func sandboxLSTool(mountDir, sub string) actool.CoreTool {
	return readTool("LS",
		"List a directory in this run's directory (confined).",
		map[string]any{
			"type":       "object",
			"properties": map[string]any{"path": map[string]any{"type": "string", "description": "directory within the run directory (default: the run directory)"}},
		},
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(in, &a)
			root, err := openRunRoot(mountDir, sub)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer root.Close()
			name := relWithin(a.Path)
			if name == "" {
				name = "."
			}
			// Non-blocking open + require a directory, so a planted FIFO/device at
			// the path cannot hang the host.
			d, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				return actool.Errorf("ls: " + err.Error()), nil
			}
			if fi, statErr := d.Stat(); statErr != nil || !fi.IsDir() {
				d.Close()
				return actool.Errorf("ls: not a directory"), nil
			}
			defer d.Close()
			ents, err := d.ReadDir(-1)
			if err != nil {
				return actool.Errorf("ls: " + err.Error()), nil
			}
			var b strings.Builder
			for _, e := range ents {
				suffix := ""
				if e.IsDir() {
					suffix = "/"
				}
				b.WriteString(e.Name() + suffix + "\n")
			}
			if b.Len() == 0 {
				return actool.Text("(empty)"), nil
			}
			return actool.Text(b.String()), nil
		})
}

// shellQuote single-quotes s for safe use in a `cd <s>` prefix.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
