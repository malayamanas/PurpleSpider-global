package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/malayamanas/PurpleSpider-global/agent"
	"github.com/malayamanas/PurpleSpider-global/db"
	"github.com/malayamanas/PurpleSpider-global/sandbox"
)

// P3b step 3 server glue: provision/tear down a per-task containerized-exec
// sandbox and expose it to the worker via the agent.SandboxFor seam. Opt-in via
// the sandbox_exec setting (default off); fails CLOSED — when it is on but a
// sandbox cannot be provisioned, the worker's Bash is a runner that errors (never
// a silent fall-back to host execution).

// sandboxProxyHost is the hostname the sandbox's egress sidecar uses to reach the
// per-task scope proxy on the host. host.docker.internal resolves to the docker
// host on Docker Desktop/Colima and, via the sidecar's --add-host host-gateway,
// on Linux too.
const sandboxProxyHost = "host.docker.internal"

// sandboxRunner adapts a *sandbox.Sandbox to agent.SandboxRunner for one run.
type sandboxRunner struct {
	sb     *sandbox.Sandbox // nil → fail-closed: every Exec errors
	subdir string           // run subdir relative to the container mount
	reason string           // why sb is nil (surfaced to the agent)
}

func (r sandboxRunner) WorkSubdir() string { return r.subdir }

func (r sandboxRunner) Exec(ctx context.Context, command string, timeout time.Duration) (string, int, bool, error) {
	if r.sb == nil {
		return "", -1, false, fmt.Errorf("sandbox unavailable: %s", r.reason)
	}
	return r.sb.Exec(ctx, command, timeout)
}

// classifyHostExecTools returns the tool names and mcp__<server>__ name-prefixes
// that run OUTSIDE the task sandbox (in the host server process) and so must be
// dropped from a sandboxed worker. ALLOWLIST, not denylist — anything not known-
// safe is dropped, so a future unknown custom kind / MCP transport fails closed:
//   - every operator-defined custom tool (command/script/shell exec AND http
//     egress — all run host-side) is dropped; only built-in domain tools are kept.
//   - every MCP server whose transport is not http/sse (i.e. stdio or unknown) is
//     dropped (stdio execs a host process; unknown is treated as unsafe).
//
// Pure → unit-testable without a database.
func classifyHostExecTools(customTools []*db.Tool, mcpServers []*db.MCPServer) (names, prefixes []string) {
	for _, t := range customTools {
		if t.System || t.Kind == "builtin" {
			continue // built-in domain tool (DB ops, no host egress): keep
		}
		names = append(names, t.Key)
	}
	for _, m := range mcpServers {
		if m.Transport == "http" || m.Transport == "sse" {
			continue // network transport to a fixed operator endpoint: keep
		}
		prefixes = append(prefixes, "mcp__"+m.Name+"__")
	}
	return names, prefixes
}

// sandboxExcludedHostTools computes the host-exec tool denylist from the live tool
// catalog + MCP transports. It FAILS CLOSED: a catalog read error is returned so
// the caller refuses to run uncontained rather than proceeding with an empty list.
func (s *Server) sandboxExcludedHostTools() (names, prefixes []string, err error) {
	customTools, err := s.m.pg.ListCustomTools()
	if err != nil {
		return nil, nil, fmt.Errorf("list custom tools: %w", err)
	}
	mcpServers, err := s.m.pg.ListMCP()
	if err != nil {
		return nil, nil, fmt.Errorf("list mcp servers: %w", err)
	}
	names, prefixes = classifyHostExecTools(customTools, mcpServers)
	return names, prefixes, nil
}

// wireSandboxExec installs the agent seams. Called once at construction.
func (s *Server) wireSandboxExec() {
	agent.SandboxExcludeHostTools = func(ctx context.Context) ([]string, []string, error) {
		return s.sandboxExcludedHostTools()
	}
	agent.SandboxFor = func(ctx context.Context, agentKey string) agent.SandboxRunner {
		ri := agent.RunInfoFrom(ctx)
		if ri.TaskID == 0 || !s.m.SandboxExecEnabled() {
			return nil // not active → worker keeps host tools
		}
		taskID := strconv.FormatInt(ri.TaskID, 10)
		subdir := fmt.Sprintf("i%d", ri.IntentID)
		sb, reason := s.ensureTaskSandbox(taskID)
		// Always return a runner when sandbox_exec is on (fail-closed): a nil sb
		// makes Bash error rather than falling back to host execution.
		return sandboxRunner{sb: sb, subdir: subdir, reason: reason}
	}
}

// ensureTaskSandbox returns the task's sandbox, provisioning it on first use.
// On failure it returns (nil, reason) so the caller fails closed. Provisioning
// requires: Docker reachable, an image configured, and a per-task scope proxy
// (egress_scope_enforce on) to route egress through.
func (s *Server) ensureTaskSandbox(taskID string) (*sandbox.Sandbox, string) {
	// Serialise provisioning per task so two concurrent worker runs can't each
	// start a container (duplicate-name conflict / orphan). The lock is held across
	// the slow docker calls, but only for the SAME task.
	mu, _ := s.sandboxProvision.LoadOrStore(taskID, &sync.Mutex{})
	pm := mu.(*sync.Mutex)
	pm.Lock()
	defer pm.Unlock()

	s.taskSandboxMu.Lock()
	if sb := s.taskSandboxes[taskID]; sb != nil {
		s.taskSandboxMu.Unlock()
		return sb, ""
	}
	gen0 := s.sandboxGen // capture the runtime generation before the slow provision
	s.taskSandboxMu.Unlock()

	image := s.m.SandboxImage()
	if image == "" {
		return nil, s.sandboxFail(taskID, "sandbox_exec is on but no sandbox_image is configured")
	}
	if !s.m.EgressScopeEnforced() {
		return nil, s.sandboxFail(taskID, "sandbox_exec requires egress scope enforcement (enable egress_scope_enforce)")
	}
	ctx, cancel := context.WithTimeout(s.ctx, 6*time.Minute)
	defer cancel()
	if !sandbox.DockerAvailable(ctx) {
		return nil, s.sandboxFail(taskID, "docker is not reachable")
	}
	// The per-task scope proxy (bound to all interfaces when sandbox_exec is on)
	// is the sandbox's only egress. Reuse/build it via the same path the live
	// egress wiring uses.
	proxyTarget := s.scopeProxyTargetFor(taskID)
	if proxyTarget == "" {
		return nil, s.sandboxFail(taskID, "no per-task scope proxy available for egress")
	}
	// Mount ONLY the dedicated sandbox workspace, not the whole task dir, so the
	// task's host-managed dirs (transcripts, cmd-output, run dirs) are not
	// container-reachable. Matches agent.sandboxWorkspace.
	hostDir := filepath.Join(s.m.dir, "tasks", taskID, "sandbox")
	if err := os.MkdirAll(hostDir, 0o750); err != nil {
		return nil, s.sandboxFail(taskID, "create sandbox workspace: "+err.Error())
	}

	sb, err := sandbox.Start(ctx, sandbox.Options{
		TaskID:      taskID,
		Image:       image,
		HostDir:     hostDir,
		WorkDir:     "/work",
		ProxyTarget: proxyTarget,
	})
	if err != nil {
		return nil, s.sandboxFail(taskID, err.Error())
	}
	s.taskSandboxMu.Lock()
	if existing := s.taskSandboxes[taskID]; existing != nil { // lost a race
		s.taskSandboxMu.Unlock()
		sb.Close(ctx)
		return existing, ""
	}
	if s.sandboxGen != gen0 { // evicted/torn down while we were provisioning → discard
		s.taskSandboxMu.Unlock()
		sb.Close(ctx)
		return nil, s.sandboxFail(taskID, "task runtime was evicted during sandbox provisioning")
	}
	s.taskSandboxes[taskID] = sb
	delete(s.sandboxFailLog, taskID)
	s.taskSandboxMu.Unlock()
	log.Printf("[sandbox-exec] task %s: container sandbox ready (image=%s)", taskID, image)
	return sb, ""
}

// scopeProxyTargetFor returns the container-reachable host:port of the task's
// scope proxy, or "" if none is running. The proxy is bound to all interfaces
// (see buildTaskScopeProxy) when sandbox_exec is on, so the sidecar reaches it via
// host.docker.internal:<port>.
func (s *Server) scopeProxyTargetFor(taskID string) string {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	sp := s.taskProxies[taskID]
	if sp == nil {
		return ""
	}
	purl := sp.ProxyURL() // http://0.0.0.0:<port>
	if purl == "" {
		return ""
	}
	if _, port, ok := splitHostPort(purl); ok {
		return sandboxProxyHost + ":" + port
	}
	return ""
}

// sandboxFail records (de-duped per task) and returns a provisioning-failure
// reason. Keeps the log quiet across repeated worker runs on the same failure.
func (s *Server) sandboxFail(taskID, reason string) string {
	s.taskSandboxMu.Lock()
	if !s.sandboxFailLog[taskID] {
		s.sandboxFailLog[taskID] = true
		log.Printf("[sandbox-exec] task %s: FAIL CLOSED — %s", taskID, reason)
	}
	s.taskSandboxMu.Unlock()
	return reason
}

// forgetTaskSandbox tears down a task's sandbox. Called from forgetTaskAgents.
func (s *Server) forgetTaskSandbox(taskID string) {
	s.taskSandboxMu.Lock()
	sb := s.taskSandboxes[taskID]
	delete(s.taskSandboxes, taskID)
	delete(s.sandboxFailLog, taskID)
	s.sandboxGen++ // discard any provision racing this teardown
	s.taskSandboxMu.Unlock()
	if sb != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		sb.Close(ctx)
	}
}

// splitHostPort extracts host and port from an http:// URL. Minimal; the proxy
// URL is always http://host:port.
func splitHostPort(rawURL string) (host, port string, ok bool) {
	const p = "http://"
	if len(rawURL) <= len(p) || rawURL[:len(p)] != p {
		return "", "", false
	}
	hp := rawURL[len(p):]
	for i := len(hp) - 1; i >= 0; i-- {
		if hp[i] == ':' {
			return hp[:i], hp[i+1:], true
		}
	}
	return "", "", false
}
