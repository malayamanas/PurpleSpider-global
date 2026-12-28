package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/malayamanas/PurpleSpider-global/db"
	"github.com/malayamanas/PurpleSpider-global/sandbox"
)

func TestSandboxRunnerFailsClosedWhenNil(t *testing.T) {
	r := sandboxRunner{sb: nil, reason: "docker down"}
	if _, _, _, err := r.Exec(context.Background(), "echo hi", time.Second); err == nil {
		t.Error("nil-sb runner must fail closed (error), never run on host")
	}
}

func TestEnsureTaskSandboxFailClosedReasons(t *testing.T) {
	// No image configured → refuse with a clear reason.
	s := &Server{ctx: context.Background(), m: &Manager{sandboxImage: "", egressScopeOn: true}, taskSandboxes: map[string]*sandbox.Sandbox{}, sandboxFailLog: map[string]bool{}}
	if sb, reason := s.ensureTaskSandbox("7"); sb != nil || !strings.Contains(reason, "sandbox_image") {
		t.Errorf("no image: got sb=%v reason=%q", sb, reason)
	}
	// Image set but egress enforcement off → refuse (sandbox needs the scope proxy).
	s2 := &Server{ctx: context.Background(), m: &Manager{sandboxImage: "my/img", egressScopeOn: false}, taskSandboxes: map[string]*sandbox.Sandbox{}, sandboxFailLog: map[string]bool{}}
	if sb, reason := s2.ensureTaskSandbox("7"); sb != nil || !strings.Contains(reason, "egress") {
		t.Errorf("egress off: got sb=%v reason=%q", sb, reason)
	}
}

func TestClassifyHostExecTools(t *testing.T) {
	custom := []*db.Tool{
		{Key: "run_cmd", Kind: "command"},
		{Key: "run_py", Kind: "script"},
		{Key: "open_shell", Kind: "shell"},
		{Key: "call_api", Kind: "http"},                     // http custom egresses host-side → dropped
		{Key: "future_kind", Kind: "something_new"},         // unknown → dropped (fail-closed)
		{Key: "report_finding", Kind: "builtin"},            // builtin domain tool → kept
		{Key: "list_assets", System: true, Kind: "command"}, // system tool → kept
	}
	servers := []*db.MCPServer{
		{Name: "browser", Transport: "stdio"},    // host exec, dropped
		{Name: "weird", Transport: "experiment"}, // unknown transport → dropped (fail-closed)
		{Name: "remote", Transport: "http"},      // network, kept
		{Name: "legacy", Transport: "sse"},       // network, kept
	}
	names, prefixes := classifyHostExecTools(custom, servers)
	wantNames := map[string]bool{"run_cmd": true, "run_py": true, "open_shell": true, "call_api": true, "future_kind": true}
	if len(names) != len(wantNames) {
		t.Fatalf("names = %v, want %v", names, wantNames)
	}
	for _, n := range names {
		if !wantNames[n] {
			t.Errorf("unexpected dropped tool %q (builtin/system must be kept)", n)
		}
	}
	wantPrefixes := map[string]bool{"mcp__browser__": true, "mcp__weird__": true}
	if len(prefixes) != len(wantPrefixes) {
		t.Fatalf("prefixes = %v, want %v", prefixes, wantPrefixes)
	}
	for _, p := range prefixes {
		if !wantPrefixes[p] {
			t.Errorf("unexpected dropped MCP prefix %q (http/sse must be kept)", p)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	cases := map[string][2]string{
		"http://0.0.0.0:54321":  {"0.0.0.0", "54321"},
		"http://127.0.0.1:8080": {"127.0.0.1", "8080"},
	}
	for in, want := range cases {
		h, p, ok := splitHostPort(in)
		if !ok || h != want[0] || p != want[1] {
			t.Errorf("splitHostPort(%q) = %q,%q,%v", in, h, p, ok)
		}
	}
	if _, _, ok := splitHostPort("not-a-url"); ok {
		t.Error("non-url should not parse")
	}
}
