package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/malayamanas/PurpleSpider-global/agent"
	"github.com/malayamanas/PurpleSpider-global/codescan"
)

// Grey-box source-code tools (P1). A task may carry a RepoSpec (local path or git
// URL); these per-task worker tools give the agent a confined, read-only,
// never-execute view of that repo (codescan package) and let it record code facts
// into the exploration graph and correlate a source sink with a live finding.
//
// Containment is defense-in-depth, not a hard sandbox (true isolation is the
// deferred per-task container, P3b step 3): codescan refuses path escapes, follows
// no symlinks out of the tree, honours .gitignore/.purplespiderignore, never reads
// .git, and executes nothing from the repo.

const cloneTimeout = 5 * time.Minute

// errNoRepo is surfaced to the agent when a code tool runs on a task with no source.
var errNoRepo = errors.New("no source repository is configured for this task (set repo_spec when creating the task)")

type taskRepoHandle struct {
	repo   *codescan.Repo
	cloned bool   // true when we git-cloned it (so teardown removes it)
	dir    string // clone destination, for teardown
}

// looksLikeGitURL reports whether spec should be cloned rather than opened as a
// local path: an explicit scheme, or scp-style git@host:path.
func looksLikeGitURL(spec string) bool {
	if strings.Contains(spec, "://") {
		return true
	}
	if at := strings.Index(spec, "@"); at > 0 && strings.Contains(spec[at:], ":") {
		return true
	}
	return false
}

// repoForTask returns the task's repo, opening/cloning it on first use. The slow
// open/clone runs WITHOUT the lock; a lost race just discards the loser's work.
func (s *Server) repoForTask(taskID string) (*codescan.Repo, error) {
	s.taskRepoMu.Lock()
	if h := s.taskRepos[taskID]; h != nil {
		s.taskRepoMu.Unlock()
		return h.repo, nil
	}
	s.taskRepoMu.Unlock()

	t := s.m.ResolveTask(taskID)
	if t == nil {
		return nil, errors.New("task not found")
	}
	spec := strings.TrimSpace(t.RepoSpec)
	if spec == "" {
		return nil, errNoRepo
	}

	var (
		repo   *codescan.Repo
		err    error
		cloned bool
		dir    string
	)
	if looksLikeGitURL(spec) {
		// Deliberately NOT under tasks/<id>: that directory is bundled into task
		// archives, and the clone (even post-.git-strip) should not ride into an
		// archive. code-cache/ is transient and removed on teardown.
		dir = filepath.Join(s.m.dir, "code-cache", taskID)
		_ = os.RemoveAll(dir) // clear any stale prior clone (Clone requires a fresh dir)
		ctx, cancel := context.WithTimeout(s.ctx, cloneTimeout)
		repo, err = codescan.Clone(ctx, spec, dir)
		cancel()
		cloned = true
	} else {
		repo, err = codescan.Open(spec)
	}
	if err != nil {
		return nil, err
	}

	s.taskRepoMu.Lock()
	if h := s.taskRepos[taskID]; h != nil { // lost the race — keep the winner
		s.taskRepoMu.Unlock()
		if cloned {
			_ = os.RemoveAll(dir)
		}
		return h.repo, nil
	}
	s.taskRepos[taskID] = &taskRepoHandle{repo: repo, cloned: cloned, dir: dir}
	s.taskRepoMu.Unlock()
	return repo, nil
}

// forgetTaskRepo drops a task's repo and removes its cloned working copy. It
// removes the code-cache directory unconditionally (not only when an in-memory
// handle exists), so a clone orphaned by a restart is still reaped; a repo opened
// from a local path is left on disk (we did not create it).
func (s *Server) forgetTaskRepo(taskID string) {
	s.taskRepoMu.Lock()
	delete(s.taskRepos, taskID)
	s.taskRepoMu.Unlock()
	if isNumericID(taskID) {
		_ = os.RemoveAll(filepath.Join(s.m.dir, "code-cache", taskID))
	}
}

// purgeCodeCache removes the whole code-cache directory at startup, clearing any
// clones orphaned by a prior crash or restart.
func (s *Server) purgeCodeCache() {
	_ = os.RemoveAll(filepath.Join(s.m.dir, "code-cache"))
}

// isNumericID reports whether id is a non-empty run of digits (a task id), so it
// is safe to interpolate into a filesystem path.
func isNumericID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// repoForCtx resolves the repo for the task that owns the current tool call.
func (s *Server) repoForCtx(ctx context.Context) (*codescan.Repo, string, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID == 0 {
		return nil, "", errors.New("code tools are only available inside a task run")
	}
	taskID := strconv.FormatInt(ri.TaskID, 10)
	repo, err := s.repoForTask(taskID)
	return repo, taskID, err
}

// --- tool set ---

// codeTools returns the grey-box source tools, injected via hostTools and bound
// (by default) to the worker agent.
func (s *Server) codeTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolCodeSearch(),
		s.toolReadSource(),
		s.toolListRoutes(),
		s.toolRecordCodeFact(),
		s.toolLinkFindingSource(),
	}
}

func (s *Server) toolCodeSearch() actool.CoreTool {
	return wrTool("code_search",
		"Search the task's grey-box source repository (read-only). Returns matching lines with file path and line number. Honours .gitignore/.purplespiderignore, skips binary files, never reads .git, and executes nothing.",
		objSchema(map[string]any{
			"query":       strParam("text or (with regex=true) a Go RE2 regular expression to search for"),
			"regex":       map[string]any{"type": "boolean", "description": "treat query as a regular expression (default false = literal substring)"},
			"ignore_case": map[string]any{"type": "boolean", "description": "case-insensitive match (default false)"},
			"path_glob":   strParam("optional: only files whose repo-relative path matches this glob, e.g. *.go or src/**/*.ts"),
			"max_hits":    map[string]any{"type": "integer", "description": "cap on results (default 50, max 200)"},
			"context":     map[string]any{"type": "integer", "description": "lines of context around each hit (0-20, default 0)"},
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			repo, _, err := s.repoForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				Query      string `json:"query"`
				Regex      bool   `json:"regex"`
				IgnoreCase bool   `json:"ignore_case"`
				PathGlob   string `json:"path_glob"`
				MaxHits    int    `json:"max_hits"`
				Context    int    `json:"context"`
			}
			_ = json.Unmarshal(in, &a)
			res, err := repo.Search(codescan.SearchOptions{
				Query: a.Query, Regex: a.Regex, IgnoreCase: a.IgnoreCase, PathGlob: a.PathGlob,
				MaxHits: a.MaxHits, ContextBefore: a.Context, ContextAfter: a.Context,
			})
			if err != nil {
				return actool.Errorf("code_search: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (s *Server) toolReadSource() actool.CoreTool {
	return wrTool("read_source",
		"Read a file from the task's grey-box source repository (read-only), optionally a line range. Refuses paths outside the repo, symlinks, ignored files, .git, binary and oversize files.",
		objSchema(map[string]any{
			"path":  strParam("repo-relative path, e.g. src/app/handler.go"),
			"start": map[string]any{"type": "integer", "description": "1-based first line (default 1 = top)"},
			"end":   map[string]any{"type": "integer", "description": "1-based last line inclusive (default 0 = to EOF, capped)"},
		}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			repo, _, err := s.repoForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				Path  string `json:"path"`
				Start int    `json:"start"`
				End   int    `json:"end"`
			}
			_ = json.Unmarshal(in, &a)
			res, err := repo.ReadFile(a.Path, a.Start, a.End)
			if err != nil {
				return actool.Errorf("read_source: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(res, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (s *Server) toolListRoutes() actool.CoreTool {
	return wrTool("list_routes",
		"Extract HTTP routes from the task's grey-box source repository using framework-aware heuristics (Go net/http+chi, Express, Flask/FastAPI/Django, Spring, Rails). Best-effort static extraction: may miss dynamically built routes. Returns {method, path, framework, file, line}.",
		objSchema(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			repo, _, err := s.repoForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			routes, err := repo.Routes()
			if err != nil {
				return actool.Errorf("list_routes: " + err.Error()), nil
			}
			b, _ := json.MarshalIndent(map[string]any{"routes": routes, "count": len(routes)}, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (s *Server) toolRecordCodeFact() actool.CoreTool {
	return wrTool("record_code_fact",
		"Record a notable source-code fact into the exploration graph (kind=fact, source=code), e.g. a dangerous sink, a secret, or a route worth testing. Use after code_search/read_source to persist what you found.",
		objSchema(map[string]any{
			"summary": strParam("one-line description of the code fact"),
			"file":    strParam("repo-relative file path the fact is in"),
			"line":    map[string]any{"type": "integer", "description": "1-based line number (0 if not line-specific)"},
			"detail":  strParam("optional supporting detail (a snippet, why it matters)"),
		}, "summary"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			_, taskID, err := s.repoForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				Summary string `json:"summary"`
				File    string `json:"file"`
				Line    int    `json:"line"`
				Detail  string `json:"detail"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Summary) == "" {
				return actool.Errorf("record_code_fact: summary is required"), nil
			}
			t := s.m.ResolveTask(taskID)
			if t == nil || t.Store == nil {
				return actool.Errorf("record_code_fact: task exploration store unavailable"), nil
			}
			payload := map[string]any{
				"source":  "code",
				"summary": a.Summary,
				"file":    a.File,
				"line":    a.Line,
			}
			if strings.TrimSpace(a.Detail) != "" {
				payload["detail"] = a.Detail
			}
			id, err := t.Store.AddNode("fact", payload, 0, "confirmed", "codescan", nil)
			if err != nil {
				return actool.Errorf("record_code_fact: " + err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("recorded code fact #%d", id)), nil
		})
}

func (s *Server) toolLinkFindingSource() actool.CoreTool {
	return wrTool("link_finding_source",
		"Correlate a live finding with its source-code location: records a code fact (source=code) that references the finding id, linking the confirmed live vulnerability to the sink in the repo.",
		objSchema(map[string]any{
			"finding_id": map[string]any{"type": "integer", "description": "the finding's numeric id"},
			"file":       strParam("repo-relative file path of the sink"),
			"line":       map[string]any{"type": "integer", "description": "1-based line number of the sink (0 if unknown)"},
			"note":       strParam("how the code location explains or confirms the finding"),
		}, "finding_id", "file"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			_, taskID, err := s.repoForCtx(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				FindingID int64  `json:"finding_id"`
				File      string `json:"file"`
				Line      int    `json:"line"`
				Note      string `json:"note"`
			}
			_ = json.Unmarshal(in, &a)
			if a.FindingID <= 0 || strings.TrimSpace(a.File) == "" {
				return actool.Errorf("link_finding_source: finding_id and file are required"), nil
			}
			t := s.m.ResolveTask(taskID)
			if t == nil || t.Store == nil {
				return actool.Errorf("link_finding_source: task exploration store unavailable"), nil
			}
			payload := map[string]any{
				"source":         "code",
				"summary":        fmt.Sprintf("source of finding #%d: %s:%d", a.FindingID, a.File, a.Line),
				"file":           a.File,
				"line":           a.Line,
				"linked_finding": a.FindingID,
			}
			if strings.TrimSpace(a.Note) != "" {
				payload["detail"] = a.Note
			}
			id, err := t.Store.AddNode("fact", payload, 0, "confirmed", "codescan", nil)
			if err != nil {
				return actool.Errorf("link_finding_source: " + err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("linked finding #%d to %s:%d (fact #%d)", a.FindingID, a.File, a.Line, id)), nil
		})
}

// seedCodeTools seeds the grey-box tools into the tools table, default-bound to the
// worker agent (first-insert only, like the other host-tool seeds).
func (s *Server) seedCodeTools() {
	workerAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range s.codeTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, workerAgents)
	}
}
