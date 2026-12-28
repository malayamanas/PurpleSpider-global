package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/malayamanas/PurpleSpider-global/db"
)

// doMCP sends one JSON-RPC message to a bare server's dispatchMCP (meta methods
// touch no DB).
func doMCP(t *testing.T, s *Server, method string, id string, params any) *mcpResponse {
	t.Helper()
	var pr json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		pr = b
	}
	var idRaw json.RawMessage
	if id != "" {
		idRaw = json.RawMessage(id)
	}
	resp, isNotif := s.dispatchMCP(httptest.NewRequest("POST", "/api/mcp", nil), mcpRequest{JSONRPC: "2.0", ID: idRaw, Method: method, Params: pr})
	if isNotif {
		t.Fatalf("method %q unexpectedly treated as a notification", method)
	}
	return resp
}

func TestMCPInitializeEchoesClientProtocol(t *testing.T) {
	s := &Server{}
	resp := doMCP(t, s, "initialize", "1", map[string]any{"protocolVersion": "2024-11-05"})
	if resp.Error != nil {
		t.Fatalf("initialize error: %+v", resp.Error)
	}
	res := resp.Result.(map[string]any)
	if res["protocolVersion"] != "2024-11-05" {
		t.Errorf("want echoed protocol 2024-11-05, got %v", res["protocolVersion"])
	}
	caps := res["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok {
		t.Errorf("initialize should advertise tools capability: %v", caps)
	}
	si := res["serverInfo"].(map[string]any)
	if si["name"] != mcpServerName {
		t.Errorf("serverInfo.name = %v, want %s", si["name"], mcpServerName)
	}
}

func TestMCPInitializeDefaultsProtocolWhenAbsent(t *testing.T) {
	resp := doMCP(t, &Server{}, "initialize", "1", map[string]any{})
	res := resp.Result.(map[string]any)
	if res["protocolVersion"] != mcpDefaultProtocol {
		t.Errorf("want default protocol %s, got %v", mcpDefaultProtocol, res["protocolVersion"])
	}
}

func TestMCPToolsListAdvertisesBothTools(t *testing.T) {
	resp := doMCP(t, &Server{}, "tools/list", "2", nil)
	if resp.Error != nil {
		t.Fatalf("tools/list error: %+v", resp.Error)
	}
	tools := resp.Result.(map[string]any)["tools"].([]map[string]any)
	names := map[string]bool{}
	for _, tl := range tools {
		names[tl["name"].(string)] = true
		if _, ok := tl["inputSchema"]; !ok {
			t.Errorf("tool %v lacks inputSchema", tl["name"])
		}
	}
	for _, want := range []string{"list_findings", "get_remediation_prompt"} {
		if !names[want] {
			t.Errorf("tools/list missing %q (got %v)", want, names)
		}
	}
}

func TestMCPPingEmptyResult(t *testing.T) {
	resp := doMCP(t, &Server{}, "ping", "3", nil)
	if resp.Error != nil || resp.Result == nil {
		t.Fatalf("ping should return empty result, got result=%v err=%+v", resp.Result, resp.Error)
	}
}

func TestMCPMethodNotFound(t *testing.T) {
	resp := doMCP(t, &Server{}, "resources/list", "4", nil)
	if resp.Error == nil || resp.Error.Code != rpcMethodNotFound {
		t.Fatalf("want method-not-found, got %+v", resp.Error)
	}
}

func TestMCPUnknownToolIsInvalidParams(t *testing.T) {
	resp := doMCP(t, &Server{}, "tools/call", "5", map[string]any{"name": "no_such_tool", "arguments": map[string]any{}})
	if resp.Error == nil || resp.Error.Code != rpcInvalidParams {
		t.Fatalf("unknown tool should be invalid-params, got %+v", resp.Error)
	}
}

func TestMCPGetRemediationPromptRejectsBadID(t *testing.T) {
	// id<=0 is rejected before any DB access, so a bare server suffices.
	resp := doMCP(t, &Server{}, "tools/call", "6", map[string]any{"name": "get_remediation_prompt", "arguments": map[string]any{"id": 0}})
	if resp.Error == nil || resp.Error.Code != rpcInvalidParams {
		t.Fatalf("id=0 should be invalid-params, got %+v", resp.Error)
	}
}

// --- HTTP transport layer ---

func TestMCPEndpointRejectsGET(t *testing.T) {
	w := httptest.NewRecorder()
	(&Server{}).mcpEndpoint(w, httptest.NewRequest("GET", "/api/mcp", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET want 405, got %d", w.Code)
	}
}

func TestMCPEndpointNotificationGets202(t *testing.T) {
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	(&Server{}).mcpEndpoint(w, httptest.NewRequest("POST", "/api/mcp", body))
	if w.Code != http.StatusAccepted {
		t.Fatalf("notification want 202, got %d (%s)", w.Code, w.Body.String())
	}
	if strings.TrimSpace(w.Body.String()) != "" {
		t.Errorf("notification should have empty body, got %q", w.Body.String())
	}
}

func TestMCPEndpointParseError(t *testing.T) {
	w := httptest.NewRecorder()
	(&Server{}).mcpEndpoint(w, httptest.NewRequest("POST", "/api/mcp", strings.NewReader(`{not json`)))
	var resp mcpResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != rpcParseError {
		t.Fatalf("want parse error, got %+v", resp.Error)
	}
}

func TestMCPEndpointRejectsBatch(t *testing.T) {
	w := httptest.NewRecorder()
	(&Server{}).mcpEndpoint(w, httptest.NewRequest("POST", "/api/mcp", strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)))
	var resp mcpResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.Error == nil || resp.Error.Code != rpcInvalidRequest {
		t.Fatalf("batch should be invalid-request, got %+v", resp.Error)
	}
}

// Regression guard: POST /api/mcp/rpc must not be shadowed by the outbound-MCP
// CRUD routes on /api/mcp and /api/mcp/{id}. A method-less /api/mcp was silently
// routed into pgSaveMCP; this replicates the real route family and asserts the
// inbound RPC path resolves to its own pattern (and that registering them all
// together does not panic on a wildcard conflict).
func TestMCPRouteDoesNotCollideWithMCPCrud(t *testing.T) {
	mux := http.NewServeMux()
	noop := func(http.ResponseWriter, *http.Request) {}
	mux.HandleFunc("GET /api/mcp", noop)
	mux.HandleFunc("POST /api/mcp", noop)
	mux.HandleFunc("DELETE /api/mcp/{id}", noop)
	mux.HandleFunc("GET /api/mcp/{id}/tools", noop)
	mux.HandleFunc("POST /api/mcp/{id}/refresh", noop)
	mux.HandleFunc("POST /api/mcp/rpc", noop) // the inbound MCP server

	cases := map[string]string{
		"/api/mcp/rpc": "POST /api/mcp/rpc",
		"/api/mcp":     "POST /api/mcp",
	}
	for path, want := range cases {
		if _, pattern := mux.Handler(httptest.NewRequest("POST", path, nil)); pattern != want {
			t.Errorf("POST %s resolved to %q, want %q", path, pattern, want)
		}
	}
}

// Gold-standard: an initialize POST routed through the real s.Handler() (auth,
// CORS, the whole mux) must come back as a JSON-RPC initialize result — proving
// the route is live and not shadowed by the CRUD save handler.
func TestMCPInitializeThroughHandlerWithDB(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	s := &Server{
		ctx:        context.Background(),
		m:          &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}},
		jwtKey:     []byte(strings.Repeat("k", 32)),
		chatBusy:   map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	// No admin password set in a fresh DB → signingKey("") == jwtKey, so a token
	// signed with jwtKey verifies.
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/mcp/rpc",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status %d, body: %s", w.Code, w.Body.String())
	}
	var resp mcpResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v (body %s)", err, w.Body.String())
	}
	if resp.Error != nil {
		t.Fatalf("initialize error: %+v", resp.Error)
	}
	res, ok := resp.Result.(map[string]any)
	if !ok || res["protocolVersion"] != "2024-11-05" {
		t.Fatalf("route did not reach the MCP server (shadowed by CRUD?): %s", w.Body.String())
	}
}

// --- DB-backed round trip ---

func TestMCPToolsRoundTripWithDB(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	s := &Server{ctx: context.Background(), m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}

	fid, err := pg.AddFinding(0, 0, "sql-injection", "MCP round-trip SQLi", "high", "id is concatenated into SQL", "sleep(5) delays 5s", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// list_findings returns our row.
	lr, rerr := s.mcpListFindings(json.RawMessage(`{"severity":"high"}`))
	if rerr != nil {
		t.Fatalf("list_findings: %+v", rerr)
	}
	listText := lr.(map[string]any)["content"].([]map[string]any)[0]["text"].(string)
	if !strings.Contains(listText, strconv.FormatInt(fid, 10)) || !strings.Contains(listText, "MCP round-trip SQLi") {
		t.Errorf("list_findings missing our finding:\n%s", listText)
	}

	// get_remediation_prompt returns a prompt built by the shared renderer.
	pr, rerr := s.mcpGetRemediationPrompt(json.RawMessage(`{"id":` + strconv.FormatInt(fid, 10) + `}`))
	if rerr != nil {
		t.Fatalf("get_remediation_prompt: %+v", rerr)
	}
	promptRes := pr.(map[string]any)
	if promptRes["isError"] != nil {
		t.Fatalf("unexpected tool error: %v", promptRes)
	}
	prompt := promptRes["content"].([]map[string]any)[0]["text"].(string)
	for _, want := range []string{"MCP round-trip SQLi", "high", "What to deliver"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt missing %q:\n%s", want, prompt)
		}
	}

	// Unknown id → tool error result (not a protocol error).
	miss, rerr := s.mcpGetRemediationPrompt(json.RawMessage(`{"id":999999999}`))
	if rerr != nil {
		t.Fatalf("missing-id should be a tool error, not protocol error: %+v", rerr)
	}
	if miss.(map[string]any)["isError"] != true {
		t.Errorf("missing id should set isError: %v", miss)
	}
}
