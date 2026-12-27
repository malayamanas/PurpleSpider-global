package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/malayamanas/PurpleSpider-global/db"
)

// TestBuildTaskScopeProxyEnforcesTaskRules verifies the P3b engine wiring end-to-end:
// a task's intercept rules are loaded into the per-task AllowlistProxy that
// buildTaskScopeProxy returns, so egress through it is allowed or blocked by the same
// rules that gate the prompt/graph layer. Skips without a database.
func TestBuildTaskScopeProxyEnforcesTaskRules(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	tk, err := pg.CreateTask("P3b egress wiring", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteTask(tk.ID)

	// A single BLOCK rule on blocked.example. With no allow rules the allowlist is
	// unconfigured → permissive, so every other host passes (matching the prompt layer).
	if _, err := pg.Assets().CreateTaskInterceptRule(tk.ID, "block", "exact_domain", "blocked.example", "", true); err != nil {
		t.Fatal(err)
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "allowed-origin-ok")
	}))
	defer origin.Close()

	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}
	task := &Task{ID: fmt.Sprintf("%d", tk.ID), ExpID: tk.ExplorationID}

	proxy, purl := s.buildTaskScopeProxy(task)
	if proxy == nil || purl == "" {
		t.Fatalf("buildTaskScopeProxy returned nil (proxy=%v url=%q)", proxy, purl)
	}
	defer proxy.Close()

	pu, _ := url.Parse(purl)
	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only
	}}

	// In-scope (not blocked) host passes through to the origin.
	resp, err := client.Get(origin.URL)
	if err != nil {
		t.Fatalf("GET allowed origin: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "allowed-origin-ok" {
		t.Fatalf("allowed origin: got %d %q, want 200 allowed-origin-ok", resp.StatusCode, body)
	}

	// The blocked host is refused at the proxy with 403 (never dialed).
	resp2, err := client.Get("http://blocked.example/")
	if err != nil {
		t.Fatalf("GET blocked host: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked host: got %d, want 403", resp2.StatusCode)
	}
}

// The per-task gate must also honor GLOBAL intercept block rules (not only task rules),
// matching the prompt layer where block = global ∪ task. Regression for the scope-bypass
// where a globally-blocked host slipped through egress.
func TestBuildTaskScopeProxyEnforcesGlobalRules(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	tk, err := pg.CreateTask("P3b global rule", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteTask(tk.ID)

	// A GLOBAL block rule (no task rule at all for this host).
	rule, err := pg.CreateAssetInterceptRule("exact_domain", "globally-blocked.example", "test", true)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteAssetInterceptRule(rule.ID)

	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}
	task := &Task{ID: fmt.Sprintf("%d", tk.ID), ExpID: tk.ExplorationID}
	proxy, purl := s.buildTaskScopeProxy(task)
	if proxy == nil {
		t.Fatal("buildTaskScopeProxy returned nil")
	}
	defer proxy.Close()

	pu, _ := url.Parse(purl)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := client.Get("http://globally-blocked.example/")
	if err != nil {
		t.Fatalf("GET globally blocked host: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("globally-blocked host: got %d, want 403 (global rule must be enforced)", resp.StatusCode)
	}
}
