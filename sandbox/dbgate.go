package sandbox

import (
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/Autumn-27/PurpleSpider/db"
)

// scopeRuleGate enforces a task's asset-intercept scope at the network layer by
// reusing the canonical block-then-allow matcher (db.EvaluateAssetGate). It does
// not reimplement any matching: the same rules that gate asset inserts and
// intents gate live egress, so the two layers can never disagree.
//
// Block and allow are evaluated in SEPARATE passes with different inputs, and
// this asymmetry is deliberate and security-critical:
//
//   - ALLOW is matched against the canonical host / IP ONLY — never the
//     free-form request URL. Letting attacker-controlled URL text (path, query,
//     userinfo, fragment) satisfy an allowlist would be an authorization
//     bypass: e.g. http://evil/?x=in-scope.example must not be authorized by a
//     fuzzy_url allow rule mentioning in-scope.example. URL-scoped *allow* rules
//     are therefore not honored by the egress proxy (host/IP/domain/CIDR allow
//     rules are); this fails closed.
//   - BLOCK is matched against the host / IP AND normalized URL variants, so a
//     block rule bites even through encoding tricks. This fails closed too:
//     more ways to match a blocklist can only deny, never authorize.
type scopeRuleGate struct {
	block []db.AssetInterceptRule
	allow []db.AssetInterceptRule
}

// NewScopeGate builds a ScopeGate from a task's split intercept rules (block =
// global ∪ task-level block, allow = task-level allowlist), as produced by
// db.(*AssetStore).TaskInterceptRulesSplit combined with
// db.(*DB).ListAssetInterceptRules.
//
// When neither list has an enabled rule the gate is permissive, matching the
// product's existing prompt-layer behavior so enabling the proxy never silently
// strands an unconfigured install. The returned gate also implements DialGuard,
// so resolved IPs are checked against block rules at dial time.
func NewScopeGate(block, allow []db.AssetInterceptRule) ScopeGate {
	return &scopeRuleGate{block: block, allow: allow}
}

// hostCandidates classifies an already-canonicalized host as a domain or IP.
func hostCandidates(host string) (domains, ips []string) {
	if host == "" {
		return nil, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil, []string{ip.String()}
	}
	return []string{host}, nil
}

// blockURLCandidates returns normalized variants of rawURL for blocklist
// matching, so encoding tricks (userinfo, fragment, percent-encoding, dot
// segments, duplicate slashes, trailing query) cannot slip a URL past a block
// rule. Returns nil when rawURL is empty.
func blockURLCandidates(rawURL string) []string {
	if rawURL == "" {
		return nil
	}
	seen := map[string]bool{}
	add := func(s string) []string {
		if s != "" && !seen[s] {
			seen[s] = true
			return []string{s}
		}
		return nil
	}
	out := add(rawURL)

	u, err := url.Parse(rawURL)
	if err != nil {
		return out
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	if decoded, err := url.PathUnescape(u.EscapedPath()); err == nil {
		u.Path = decoded
	}
	u.Path = path.Clean("/" + strings.TrimLeft(u.Path, "/"))
	u.RawPath = "" // force String() to re-encode from the cleaned, decoded Path

	out = append(out, add(u.String())...)
	noQuery := *u
	noQuery.RawQuery = ""
	out = append(out, add(noQuery.String())...)
	return out
}

// allowURLCandidates synthesizes host-anchored URLs from the ALREADY-CANONICAL
// host and port — never from the attacker-supplied request URL — so a URL-typed
// allow rule (e.g. fuzzy_url naming a host) can match the real target without
// attacker-controlled path/query/userinfo ever entering the allow decision.
func allowURLCandidates(scheme, host string, port int) []string {
	if host == "" {
		return nil
	}
	if scheme != "https" {
		scheme = "http"
	}
	hp := host
	if strings.Contains(host, ":") { // IPv6 literal
		hp = "[" + host + "]"
	}
	out := []string{scheme + "://" + hp + "/"}
	if port > 0 {
		out = append(out, scheme+"://"+net.JoinHostPort(host, strconv.Itoa(port))+"/")
	}
	return out
}

// Check denies if any block rule matches (host/IP or normalized request URL),
// otherwise applies the allowlist to the host/IP and a host-anchored synthesized
// URL only. rawURL is the full request URL on the plain-HTTP path, a synthesized
// https://host[:port]/ on CONNECT, or "" if unavailable.
func (g *scopeRuleGate) Check(host string, port int, rawURL string) Decision {
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return Decision{Allowed: false, Reason: "unspecified address is not a valid target"}
	}
	domains, ips := hostCandidates(host)

	// Block pass: host/IP + normalized request-URL variants (attacker-influenced
	// input only widens what the blocklist catches — fail-closed). allow=nil so
	// this denies only on a block match.
	if d := db.EvaluateAssetGate(g.block, nil, domains, ips, blockURLCandidates(rawURL)); !d.Allowed {
		return Decision{Allowed: false, Reason: d.Reason}
	}
	// Allow pass: host/IP + host-anchored synthesized URLs ONLY (never the
	// free-form request URL). block=nil so this denies only when an allowlist
	// exists and the target matches none.
	scheme := "http"
	if strings.HasPrefix(strings.ToLower(rawURL), "https://") {
		scheme = "https"
	}
	d := db.EvaluateAssetGate(nil, g.allow, domains, ips, allowURLCandidates(scheme, host, port))
	return Decision{Allowed: d.Allowed, Reason: d.Reason}
}

// CheckResolvedIP implements DialGuard: it enforces ONLY block rules against the
// IP actually dialed, defeating DNS-rebinding / check-then-resolve bypasses. It
// passes no allow rules, so an in-scope domain resolving to a non-allowlisted
// (but un-blocked) address is still permitted; only a blocked IP/CIDR — or an
// unspecified address, which routes to loopback and would otherwise dodge
// 127.0.0.0/8 and ::1 block rules — is rejected here.
func (g *scopeRuleGate) CheckResolvedIP(ip net.IP, _ int) Decision {
	if ip == nil || ip.IsUnspecified() {
		return Decision{Allowed: false, Reason: "unspecified or invalid resolved address"}
	}
	d := db.EvaluateAssetGate(g.block, nil, nil, []string{ip.String()}, nil)
	return Decision{Allowed: d.Allowed, Reason: d.Reason}
}
