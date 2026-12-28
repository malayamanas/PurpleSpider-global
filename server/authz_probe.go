package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/malayamanas/PurpleSpider-global/agent"
)

// P2 authorization-matrix testing: the authz_probe worker tool sends ONE request
// as each configured role AND unauthenticated, through the task's egress proxy
// (so scope rules are enforced and the traffic is recorded), and returns a
// per-role table of status / length / body snippet. The authz-matrix skill drives
// endpoint selection and interprets the diffs (a low/unauth role getting 2xx where
// only a higher role should = broken access control / IDOR).

const (
	authzProbeTimeout     = 20 * time.Second
	authzProbeSnippetSize = 2048
	authzProbeMaxBody     = 1 << 20 // cap the body we read per probe
)

// authzProbeResult is one role's probe outcome.
type authzProbeResult struct {
	Role    string `json:"role"`    // "(unauthenticated)" for the no-auth probe
	Status  int    `json:"status"`  // HTTP status, 0 on transport error
	Length  int64  `json:"length"`  // response body length (bytes read, capped)
	Snippet string `json:"snippet"` // first authzProbeSnippetSize bytes of the body
	Error   string `json:"error,omitempty"`
}

func (s *Server) authzProbeTool() actool.CoreTool {
	return wrTool("authz_probe",
		"Authorization-matrix probe (broken-access-control / IDOR). Sends ONE HTTP request as EACH role configured on this task AND unauthenticated, routed through the task's egress proxy (scope-enforced, recorded), and returns a per-role table of HTTP status, response length and a body snippet. Compare the rows: a lower-privilege role or the unauthenticated probe returning 2xx / the same body as a higher role is an access-control finding — report it with report_finding, citing the role and the status/body diff. Configure role accounts when creating the task.",
		objSchema(map[string]any{
			"url":     strParam("absolute target URL to probe (must be in the task's scope)"),
			"method":  strParam("HTTP method (default GET)"),
			"body":    strParam("optional request body"),
			"headers": map[string]any{"type": "object", "description": "optional extra headers applied to EVERY probe (on top of each role's own headers), e.g. Content-Type", "additionalProperties": map[string]any{"type": "string"}},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri := agent.RunInfoFrom(ctx)
			if ri.TaskID == 0 {
				return actool.Errorf("authz_probe is only available inside a task run"), nil
			}
			var a struct {
				URL     string            `json:"url"`
				Method  string            `json:"method"`
				Body    string            `json:"body"`
				Headers map[string]string `json:"headers"`
			}
			_ = json.Unmarshal(in, &a)
			target := strings.TrimSpace(a.URL)
			if target == "" {
				return actool.Errorf("url is required"), nil
			}
			if _, err := url.ParseRequestURI(target); err != nil {
				return actool.Errorf("bad url: " + err.Error()), nil
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = "GET"
			}
			if !authzSafeMethod(method) {
				// Read-only probes by default: a state-changing authz probe needs the
				// action-review/approval flow (a documented follow-up), so refuse it here.
				return actool.Errorf("authz_probe supports only read methods (GET/HEAD/OPTIONS); state-changing probes are not supported"), nil
			}
			// Defeat method-override smuggling that would turn a read probe into a
			// write. Agent-supplied extra headers are ALLOWLISTED (not denylisted) to
			// a small safe set, so no override header can be set regardless of spelling.
			if bad, ok := disallowedExtraHeader(a.Headers); ok {
				return actool.Errorf("authz_probe: header " + bad + " is not allowed (allowed: Accept, Accept-Language, Accept-Encoding, Content-Type)"), nil
			}
			if a.Body != "" {
				return actool.Errorf("authz_probe: a request body is not allowed on a read probe"), nil
			}
			// Parse the query strictly and refuse any method-override parameter.
			pu, perr := url.Parse(target)
			if perr != nil {
				return actool.Errorf("authz_probe: bad url"), nil
			}
			q, qerr := url.ParseQuery(pu.RawQuery)
			if qerr != nil {
				return actool.Errorf("authz_probe: malformed query string"), nil
			}
			for k := range q {
				if hasControlRune(k) {
					return actool.Errorf("authz_probe: control characters in a query parameter name are not allowed"), nil
				}
				if methodOverrideParams[normalizeParamName(k)] {
					return actool.Errorf("authz_probe: a method-override query parameter is not allowed"), nil
				}
			}
			taskID := strconv.FormatInt(ri.TaskID, 10)
			accounts, err := s.m.pg.ListTaskRoleAccounts(ri.TaskID)
			if err != nil {
				return actool.Errorf("authz_probe: load role accounts: " + err.Error()), nil
			}
			if len(accounts) == 0 {
				return actool.Errorf("authz_probe: no role accounts are configured for this task (add them when creating the task)"), nil
			}

			client := s.authzProbeClient(taskID)
			results := []authzProbeResult{s.authzOneProbe(ctx, client, method, target, a.Body, a.Headers, "(unauthenticated)", nil)}
			var skipped []string
			for _, acct := range accounts {
				label := acct.Role
				if label == "" {
					label = acct.Username
				}
				// A role's headers (session cookie / token) are bound to its origin:
				// never attach them to a different origin, or a probe could exfiltrate
				// the operator's credentials to another host.
				if !sameOrigin(target, acct.Origin) {
					skipped = append(skipped, fmt.Sprintf("%s (origin %q does not match target; credentials not sent)", label, acct.Origin))
					continue
				}
				if roleHeaderBad(acct.Headers) {
					skipped = append(skipped, fmt.Sprintf("%s (account headers contain a method-override header; refused)", label))
					continue
				}
				results = append(results, s.authzOneProbe(ctx, client, method, target, a.Body, a.Headers, label, acct.Headers))
			}
			payload := map[string]any{"method": method, "url": target, "probes": results}
			if len(skipped) > 0 {
				payload["skipped"] = skipped
			}
			out, _ := json.MarshalIndent(payload, "", "  ")
			return actool.Text(string(out)), nil
		})
}

// authzOneProbe performs one request as a role (roleHeaders) + the shared extra
// headers, following no redirects (so a 302 is visible, not swallowed).
func (s *Server) authzOneProbe(ctx context.Context, client *http.Client, method, target, body string, extra map[string]string, role string, roleHeaders map[string]string) authzProbeResult {
	res := authzProbeResult{Role: role}
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	cctx, cancel := context.WithTimeout(ctx, authzProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, method, target, rdr)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	for k, v := range roleHeaders {
		req.Header.Set(k, v)
	}
	for k, v := range extra { // shared extras win (e.g. a Content-Type the agent sets)
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, authzProbeMaxBody))
	res.Status = resp.StatusCode
	res.Length = int64(len(b))
	if len(b) > authzProbeSnippetSize {
		b = b[:authzProbeSnippetSize]
	}
	res.Snippet = string(b)
	return res
}

// authzProbeClient builds an HTTP client routed through the task's egress proxy
// (the per-task scope proxy when enforcement is on, else the recording/global
// proxy), trusting the MITM CA, and following no redirects.
func (s *Server) authzProbeClient(taskID string) *http.Client {
	proxyURL, caFile := s.taskEgressProxy(taskID)
	tr := &http.Transport{DisableKeepAlives: true}
	if proxyURL != "" {
		if pu, err := url.Parse(proxyURL); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	if caFile != "" {
		if pem, err := os.ReadFile(caFile); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
			}
		}
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       authzProbeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// taskEgressProxy returns the proxy URL + CA path the task's egress uses: the
// per-task scope proxy when one is running (scope-enforced + chained to the
// recording proxy), otherwise the recording/global proxy, or "" for direct. FAIL
// CLOSED: when egress scope enforcement is ON but no live scope proxy exists, it
// returns the dead egress proxy so the probe is refused rather than sent unscoped.
func (s *Server) taskEgressProxy(taskID string) (proxyURL, caFile string) {
	s.taskAgentMu.Lock()
	sp := s.taskProxies[taskID]
	s.taskAgentMu.Unlock()
	if sp != nil {
		if u := sp.ProxyURL(); u != "" {
			return u, s.m.ProxyCACert()
		}
	}
	if s.m.EgressScopeEnforced() {
		return deadEgressProxyURL, "" // scope enforcement on but no proxy → refuse egress
	}
	if addr := s.m.ProxyAddr(); addr != "" {
		if strings.Contains(addr, "://") {
			return addr, s.m.ProxyCACert()
		}
		return "http://" + addr, s.m.ProxyCACert()
	}
	return "", ""
}

// authzSafeMethod reports whether m is a non-state-changing HTTP method.
func authzSafeMethod(m string) bool {
	switch m {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// effectivePort returns the port to compare on, defaulting by scheme.
func effectivePort(scheme, port string) string {
	if port != "" {
		return port
	}
	switch strings.ToLower(scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// sameOrigin reports whether target is within accountOrigin. Both sides are
// normalised to (scheme, lowercase host, effective port) and ALL THREE must be
// equal, so a role's credentials can never be sent to a different scheme or port.
// accountOrigin may be a full scheme://host[:port] or a bare host[:port]; a bare
// host defaults to https (port 443). An empty origin never matches (an account
// with no declared origin is never sent its credentials).
func sameOrigin(target, accountOrigin string) bool {
	accountOrigin = strings.TrimSpace(accountOrigin)
	if accountOrigin == "" {
		return false
	}
	tu, err := url.Parse(strings.TrimSpace(target))
	if err != nil || tu.Hostname() == "" || tu.Scheme == "" {
		return false
	}
	oRaw := accountOrigin
	if !strings.Contains(oRaw, "://") {
		oRaw = "https://" + oRaw // a bare host[:port] defaults to https
	}
	ou, err := url.Parse(oRaw)
	if err != nil || ou.Hostname() == "" {
		return false
	}
	if !strings.EqualFold(ou.Scheme, tu.Scheme) {
		return false
	}
	if !strings.EqualFold(ou.Hostname(), tu.Hostname()) {
		return false
	}
	return effectivePort(ou.Scheme, ou.Port()) == effectivePort(tu.Scheme, tu.Port())
}

// allowedExtraHeaders is the small safe set of headers the AGENT may add to every
// probe. Allowlisting (not denylisting) means no method-override header can be set
// however it is spelled. Role (operator) headers are separate — see roleHeaderBad.
var allowedExtraHeaders = map[string]bool{
	"accept": true, "accept-language": true, "accept-encoding": true, "content-type": true,
}

// normalizeHeaderName lowercases, trims and maps "_" to "-" (some stacks treat
// underscores and dashes alike), so comparisons can't be dodged by spelling.
func normalizeHeaderName(k string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "_", "-")
}

// disallowedExtraHeader returns the first agent header not on the allowlist.
func disallowedExtraHeader(h map[string]string) (string, bool) {
	for k := range h {
		if !allowedExtraHeaders[normalizeHeaderName(k)] {
			return k, true
		}
	}
	return "", false
}

// methodOverrideHeaders are headers some frameworks honour to override the HTTP
// method. Operator-configured role headers legitimately carry auth (Cookie, …), so
// they are denylisted (not allowlisted) against these, with name normalisation.
var methodOverrideHeaders = map[string]bool{
	"x-http-method-override": true, "x-http-method": true, "x-method-override": true,
}

// roleHeaderBad reports whether an operator role header is a method-override header.
func roleHeaderBad(h map[string]string) bool {
	for k := range h {
		if methodOverrideHeaders[normalizeHeaderName(k)] {
			return true
		}
	}
	return false
}

// methodOverrideParams are query parameters that can override the HTTP method.
var methodOverrideParams = map[string]bool{
	"_method": true, "x_http_method_override": true, "x_http_method": true, "x_method_override": true,
}

// normalizeParamName lowercases and maps ".", " " and "-" to "_" for query keys.
// It truncates at the first NUL so a value a downstream parser would cut there
// (e.g. "_method\x00x") still normalises to the name that parser would see.
func normalizeParamName(k string) string {
	if i := strings.IndexByte(k, 0); i >= 0 {
		k = k[:i]
	}
	k = strings.ToLower(strings.TrimSpace(k))
	k = strings.NewReplacer(".", "_", " ", "_", "-", "_").Replace(k)
	return k
}

// hasControlRune reports whether s contains any control character (incl. NUL).
func hasControlRune(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

// authzTools are the P2 authorization-matrix worker tools.
func (s *Server) authzTools() []actool.CoreTool {
	return []actool.CoreTool{s.authzProbeTool()}
}

// seedAuthzTools seeds the authz tools into the tools table, default-bound to the
// worker agent (first-insert only, like the other host-tool seeds).
func (s *Server) seedAuthzTools() {
	workerAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range s.authzTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, workerAgents)
	}
}
