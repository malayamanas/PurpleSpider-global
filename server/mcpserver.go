package server

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/malayamanas/PurpleSpider-global/db"
)

// Inbound Model Context Protocol server (P4). PurpleSpider already acts as an MCP
// *client* (mcphttp, norma/mcp); this is the inverse — a minimal JSON-RPC 2.0 MCP
// *server* at POST /api/mcp/rpc so an external coding agent (Claude Code / Codex) can
// pull open findings and their remediation prompts directly. It is deliberately
// stateless (no Mcp-Session-Id), request/response only (no server-initiated SSE),
// and sits behind the same requireAuth Bearer gate as the rest of /api, so a
// client must present a valid instance token. The remediation prompt it returns
// is produced by the exact same buildRemediationPrompt renderer as the HTTP
// "Copy for Agent" endpoint, so the two surfaces never drift.

const (
	// Echoed back in initialize when the client offers no version of its own.
	mcpDefaultProtocol = "2025-06-18"
	mcpServerName      = "purplespider"

	// JSON-RPC 2.0 standard error codes.
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
	rpcInternalError  = -32603

	mcpListFindingsDefaultLimit = 50
	mcpListFindingsMaxLimit     = 200
)

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// mcpEndpoint is the HTTP transport. POST only; a request carrying an id gets a
// single application/json JSON-RPC response, a notification (no id) gets 202 with
// no body. GET/other methods are not supported (no server-initiated stream).
func (s *Server) mcpEndpoint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, "mcp endpoint accepts POST only")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeMCPError(w, nil, rpcParseError, "read error")
		return
	}
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		// JSON-RPC batching was removed in MCP 2025-06-18; reject it explicitly.
		writeMCPError(w, nil, rpcInvalidRequest, "batch requests are not supported")
		return
	}
	var req mcpRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeMCPError(w, nil, rpcParseError, "invalid JSON")
		return
	}

	resp, isNotification := s.dispatchMCP(r, req)
	if isNotification {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// dispatchMCP routes one parsed message. It returns isNotification=true (and a nil
// response) for messages that carry no id and expect no reply. Meta methods
// (initialize, ping, tools/list) touch no database; only tools/call does.
func (s *Server) dispatchMCP(r *http.Request, req mcpRequest) (*mcpResponse, bool) {
	// A message with no id is a notification: act on the ones we know, ack the rest.
	if len(req.ID) == 0 {
		return nil, true
	}

	resp := &mcpResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		resp.Result = mcpInitializeResult(req.Params)
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": mcpToolDefs()}
	case "tools/call":
		result, rerr := s.mcpToolsCall(r, req.Params)
		if rerr != nil {
			resp.Error = rerr
		} else {
			resp.Result = result
		}
	default:
		resp.Error = &mcpError{Code: rpcMethodNotFound, Message: "method not found: " + req.Method}
	}
	return resp, false
}

// mcpInitializeResult echoes the client's requested protocolVersion when present
// (maximising compatibility) and advertises only the tools capability.
func mcpInitializeResult(params json.RawMessage) map[string]any {
	proto := mcpDefaultProtocol
	if len(params) > 0 {
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(params, &p) == nil && strings.TrimSpace(p.ProtocolVersion) != "" {
			proto = p.ProtocolVersion
		}
	}
	return map[string]any{
		"protocolVersion": proto,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": mcpServerName, "version": BuildVersion},
	}
}

func mcpToolDefs() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_findings",
			"description": "List security findings from this PurpleSpider instance as compact metadata (id, name, class, severity, status, validation, assets). Optional filters: severity (high|medium|low), status, validation (unverified|validated|proven), task_id, query (free text), limit.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"severity":   map[string]any{"type": "string"},
					"status":     map[string]any{"type": "string"},
					"validation": map[string]any{"type": "string", "enum": []string{db.ValidationUnverified, db.ValidationValidated, db.ValidationProven}},
					"task_id":    map[string]any{"type": "string"},
					"query":      map[string]any{"type": "string"},
					"limit":      map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "get_remediation_prompt",
			"description": "Return a structured, fix-oriented remediation prompt for one finding by id: vulnerability facts, affected assets, impact, reproduction (request/response + proof of concept) and a deliverable ask. Paste-ready for a coding agent.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id": map[string]any{"type": "integer", "description": "finding id"},
				},
				"required": []string{"id"},
			},
		},
	}
}

// mcpToolsCall dispatches a tools/call. Protocol-level problems (bad params,
// unknown tool) come back as JSON-RPC errors; a tool that ran but failed (finding
// not found, db error) comes back as a result with isError=true, per MCP.
func (s *Server) mcpToolsCall(r *http.Request, params json.RawMessage) (any, *mcpError) {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return nil, &mcpError{Code: rpcInvalidParams, Message: "invalid params"}
	}
	switch call.Name {
	case "list_findings":
		return s.mcpListFindings(call.Arguments)
	case "get_remediation_prompt":
		return s.mcpGetRemediationPrompt(call.Arguments)
	default:
		return nil, &mcpError{Code: rpcInvalidParams, Message: "unknown tool: " + call.Name}
	}
}

func (s *Server) mcpListFindings(args json.RawMessage) (any, *mcpError) {
	var a struct {
		Severity   string `json:"severity"`
		Status     string `json:"status"`
		Validation string `json:"validation"`
		TaskID     string `json:"task_id"`
		Query      string `json:"query"`
		Limit      int    `json:"limit"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &a); err != nil {
			return nil, &mcpError{Code: rpcInvalidParams, Message: "invalid arguments"}
		}
	}
	filter := db.FindingFilter{
		Severity: normFilter(a.Severity),
		Status:   normFilter(a.Status),
		TaskID:   normFilter(a.TaskID),
		Query:    strings.TrimSpace(a.Query),
	}
	fs, err := s.m.pg.ListFindingsForExport(filter, nil)
	if err != nil {
		return mcpToolError("list findings: " + err.Error()), nil
	}
	wantValidation := normFilter(a.Validation)
	limit := a.Limit
	if limit <= 0 {
		limit = mcpListFindingsDefaultLimit
	}
	if limit > mcpListFindingsMaxLimit {
		limit = mcpListFindingsMaxLimit
	}

	type row struct {
		ID         int64    `json:"id"`
		Name       string   `json:"name,omitempty"`
		VulnClass  string   `json:"vulnclass"`
		Severity   string   `json:"severity"`
		Status     string   `json:"status"`
		Validation string   `json:"validation"`
		Assets     []string `json:"assets,omitempty"`
	}
	// Select the findings that pass the validation filter (up to limit) first and
	// gather every asset id, so assets resolve in one query rather than per-row.
	selected := make([]*db.DBFinding, 0, limit)
	var allAssetIDs []int64
	for _, f := range fs {
		if wantValidation != "" && f.Validation != wantValidation {
			continue
		}
		selected = append(selected, f)
		allAssetIDs = append(allAssetIDs, f.AssetIDs...)
		if len(selected) >= limit {
			break
		}
	}
	assets := s.resolveAssetIDs(allAssetIDs)
	rows := make([]row, 0, len(selected))
	for _, f := range selected {
		rows = append(rows, row{
			ID:         f.ID,
			Name:       f.Name,
			VulnClass:  f.VulnClass,
			Severity:   f.Severity,
			Status:     f.Status,
			Validation: f.Validation,
			Assets:     assetLabels(f.AssetIDs, assets),
		})
	}
	// Stable, caller-friendly order: id ascending.
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })

	payload, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return mcpToolError("encode findings: " + err.Error()), nil
	}
	return mcpTextResult(string(payload)), nil
}

func (s *Server) mcpGetRemediationPrompt(args json.RawMessage) (any, *mcpError) {
	var a struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, &mcpError{Code: rpcInvalidParams, Message: "invalid arguments"}
	}
	if a.ID <= 0 {
		return nil, &mcpError{Code: rpcInvalidParams, Message: "id must be a positive finding id"}
	}
	f, err := s.m.pg.GetFinding(a.ID)
	if err != nil {
		return mcpToolError("get finding: " + err.Error()), nil
	}
	if f == nil {
		return mcpToolError("finding not found"), nil
	}
	prompt := buildRemediationPrompt(f, s.resolveAssetIDs(f.AssetIDs))
	return mcpTextResult(prompt), nil
}

// mcpTextResult / mcpToolError build the two MCP tools/call result shapes.
func mcpTextResult(text string) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
}

func mcpToolError(text string) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": true}
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	writeJSON(w, http.StatusOK, &mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: code, Message: msg}})
}
