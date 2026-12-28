package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/malayamanas/PurpleSpider-global/agent"
)

func codeToolRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, c string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("main.go", "package main\n\nfunc handler() { q := \"SELECT * WHERE id=\" + id } // sink\n")
	write("routes.go", `mux.HandleFunc("GET /api/users", h)`+"\n")
	return root
}

// serverWithRepoTask builds a minimal Server whose task #7 points at repoPath.
func serverWithRepoTask(repoPath string) *Server {
	return &Server{
		ctx:       context.Background(),
		m:         &Manager{dir: filepath.Join(os.TempDir(), "ps-code-test"), tasks: map[string]*Task{"7": {ID: "7", RepoSpec: repoPath}}},
		taskRepos: map[string]*taskRepoHandle{},
	}
}

func TestCodeToolsSearchAndRead(t *testing.T) {
	s := serverWithRepoTask(codeToolRepo(t))
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7})

	// code_search finds the sink.
	r, err := s.toolCodeSearch().Call(ctx, json.RawMessage(`{"query":"SELECT"}`), nil)
	if err != nil || r.IsError {
		t.Fatalf("code_search: err=%v result=%s", err, r.Flatten())
	}
	if !strings.Contains(r.Flatten(), "main.go") {
		t.Errorf("code_search missed the sink:\n%s", r.Flatten())
	}

	// read_source returns the requested file.
	r, err = s.toolReadSource().Call(ctx, json.RawMessage(`{"path":"main.go"}`), nil)
	if err != nil || r.IsError {
		t.Fatalf("read_source: err=%v result=%s", err, r.Flatten())
	}
	if !strings.Contains(r.Flatten(), "func handler()") {
		t.Errorf("read_source wrong content:\n%s", r.Flatten())
	}

	// list_routes extracts the Go 1.22 route.
	r, err = s.toolListRoutes().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || r.IsError {
		t.Fatalf("list_routes: err=%v result=%s", err, r.Flatten())
	}
	if !strings.Contains(r.Flatten(), "/api/users") {
		t.Errorf("list_routes missed the route:\n%s", r.Flatten())
	}
}

func TestCodeToolsErrorPaths(t *testing.T) {
	s := serverWithRepoTask(codeToolRepo(t))

	// No task context (TaskID 0) → refused.
	r, _ := s.toolCodeSearch().Call(context.Background(), json.RawMessage(`{"query":"x"}`), nil)
	if !r.IsError || !strings.Contains(r.Flatten(), "task run") {
		t.Errorf("expected task-context error, got %s", r.Flatten())
	}

	// Task with no repo_spec → errNoRepo.
	s.m.tasks["8"] = &Task{ID: "8"}
	ctx8 := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 8})
	r, _ = s.toolCodeSearch().Call(ctx8, json.RawMessage(`{"query":"x"}`), nil)
	if !r.IsError || !strings.Contains(r.Flatten(), "no source repository") {
		t.Errorf("expected no-repo error, got %s", r.Flatten())
	}

	// record_code_fact with no store → graceful error, not a panic.
	ctx7 := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 7})
	r, _ = s.toolRecordCodeFact().Call(ctx7, json.RawMessage(`{"summary":"x","file":"main.go","line":3}`), nil)
	if !r.IsError {
		t.Errorf("record_code_fact with nil store should error, got %s", r.Flatten())
	}
}

func TestLooksLikeGitURL(t *testing.T) {
	git := []string{"https://github.com/o/r.git", "ssh://git@h/r", "git@github.com:o/r.git", "git://h/r"}
	local := []string{"/home/user/repo", "./rel/path", "C:/src/app", "relative"}
	for _, u := range git {
		if !looksLikeGitURL(u) {
			t.Errorf("looksLikeGitURL(%q)=false, want true", u)
		}
	}
	for _, p := range local {
		if looksLikeGitURL(p) {
			t.Errorf("looksLikeGitURL(%q)=true, want false", p)
		}
	}
}
