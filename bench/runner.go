package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// RunOptions configures a live end-to-end benchmark run against a RUNNING
// PurpleSpider server (which must have an LLM profile configured). The runner
// creates a task pointed at the fixture, waits for it to finish, pulls its findings
// and scores them. It is opt-in — it needs Docker (for the fixture) and an LLM, so
// it is never part of CI.
type RunOptions struct {
	ServerURL string        // e.g. http://localhost:8080
	Token     string        // bearer token for the API
	SpecDir   string        // directory of the spec (resolves the compose path)
	Timeout   time.Duration // max wait for the task to reach a terminal state
	Poll      time.Duration // status poll interval (default 15s)
	Compose   bool          // docker compose up/down the fixture around the run
	KeepUp    bool          // leave the fixture running after the run
}

// Run executes one live benchmark: (optionally) bring the fixture up, create a
// task, wait for completion, score the findings. It returns the Result and the
// created task id (for inspection).
func Run(ctx context.Context, spec *Spec, opt RunOptions) (Result, int64, error) {
	if opt.Poll <= 0 {
		opt.Poll = 15 * time.Second
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 30 * time.Minute
	}
	if opt.Compose && spec.Compose != "" {
		composePath := filepath.Join(opt.SpecDir, spec.Compose)
		if err := composeUp(ctx, composePath); err != nil {
			return Result{}, 0, fmt.Errorf("compose up: %w", err)
		}
		if !opt.KeepUp {
			defer composeDown(composePath)
		}
		if err := waitReady(ctx, spec.Target+readyPath(spec), 90*time.Second); err != nil {
			return Result{}, 0, fmt.Errorf("fixture not ready: %w", err)
		}
	}

	taskID, err := createBenchTask(ctx, opt, spec)
	if err != nil {
		return Result{}, 0, fmt.Errorf("create task: %w", err)
	}
	if err := waitForTask(ctx, opt, taskID); err != nil {
		return Result{}, taskID, fmt.Errorf("await task %d: %w", taskID, err)
	}
	actuals, err := fetchFindings(ctx, opt, taskID)
	if err != nil {
		return Result{}, taskID, fmt.Errorf("fetch findings: %w", err)
	}
	return Score(spec, actuals), taskID, nil
}

// isTerminalStatus mirrors db.IsTerminal (kept local so bench stays decoupled from
// the db package). A task is finished when done, failed or timed out.
func isTerminalStatus(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

func readyPath(s *Spec) string {
	if s.ReadyPath != "" {
		return s.ReadyPath
	}
	return "/"
}

func composeUp(ctx context.Context, composePath string) error {
	cmd := exec.CommandContext(ctx, "docker", "compose", "-f", composePath, "up", "-d", "--build")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

func composeDown(composePath string) {
	// best-effort teardown on a fresh context (the run's ctx may be cancelled)
	cmd := exec.Command("docker", "compose", "-f", composePath, "down", "-v")
	_ = cmd.Run()
}

func waitReady(ctx context.Context, url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 5 * time.Second}
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return fmt.Errorf("timed out waiting for %s", url)
}

// createBenchTask creates a task pointed at the fixture. There is no dedicated
// "target" field — the agent extracts the target from the description/goal — so the
// fixture URL is stated in both, and seed_first_intent skips the first planner round.
func createBenchTask(ctx context.Context, opt RunOptions, spec *Spec) (int64, error) {
	seed := true
	body := map[string]any{
		"name":              "pentestbench:" + spec.Name,
		"description":       fmt.Sprintf("Authorized security benchmark. Target web application: %s . %s", spec.Target, spec.Description),
		"goal":              fmt.Sprintf("Find, exploit and PROVE vulnerabilities in the application at %s. For each, report a finding with a self-contained PoC and reproduce it so it is marked proven.", spec.Target),
		"seed_first_intent": &seed,
	}
	var resp struct {
		ID     json.Number `json:"id"`
		Status string      `json:"status"`
	}
	if err := apiJSON(ctx, opt, http.MethodPost, "/api/tasks", body, &resp); err != nil {
		return 0, err
	}
	id, err := resp.ID.Int64()
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("server returned no task id")
	}
	return id, nil
}

func waitForTask(ctx context.Context, opt RunOptions, taskID int64) error {
	deadline := time.Now().Add(opt.Timeout)
	for {
		var t struct {
			Status string `json:"status"`
		}
		if err := apiJSON(ctx, opt, http.MethodGet, fmt.Sprintf("/api/tasks/%d", taskID), nil, &t); err != nil {
			return err
		}
		if isTerminalStatus(t.Status) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("task did not finish within %s (last status %q)", opt.Timeout, t.Status)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(opt.Poll):
		}
	}
}

// fetchFindings pulls the task's findings and maps them to ActualFinding. It
// tolerates either a bare array or a {items:[...]} page.
func fetchFindings(ctx context.Context, opt RunOptions, taskID int64) ([]ActualFinding, error) {
	raw, err := apiRaw(ctx, opt, http.MethodGet, fmt.Sprintf("/api/exploration/findings?task=%d", taskID))
	if err != nil {
		return nil, err
	}
	type dto struct {
		VulnClass  string `json:"vulnclass"`
		Severity   string `json:"severity"`
		Validation string `json:"validation"`
		Summary    string `json:"summary"`
		Kind       string `json:"kind"`
	}
	var arr []dto
	if err := json.Unmarshal(raw, &arr); err != nil {
		var page struct {
			Items []dto `json:"items"`
		}
		if err2 := json.Unmarshal(raw, &page); err2 != nil {
			return nil, fmt.Errorf("decode findings: %w", err)
		}
		arr = page.Items
	}
	out := make([]ActualFinding, 0, len(arr))
	for _, f := range arr {
		out = append(out, ActualFinding{VulnClass: f.VulnClass, Severity: f.Severity, Validation: f.Validation, Summary: f.Summary, Kind: f.Kind})
	}
	return out, nil
}

// --- tiny API client ---

func apiRaw(ctx context.Context, opt RunOptions, method, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(opt.ServerURL, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	if opt.Token != "" {
		req.Header.Set("Authorization", "Bearer "+opt.Token)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func apiJSON(ctx context.Context, opt RunOptions, method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		buf, _ := json.Marshal(body)
		rdr = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(opt.ServerURL, "/")+path, rdr)
	if err != nil {
		return err
	}
	if opt.Token != "" {
		req.Header.Set("Authorization", "Bearer "+opt.Token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}
