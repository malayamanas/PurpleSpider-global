package sandbox

import (
	"net"

	"github.com/Autumn-27/PurpleSpider/db"
)

// scopeRuleGate enforces a task's asset-intercept scope at the network layer by
// reusing the canonical block-then-allow matcher (db.EvaluateAssetGate). It does
// not reimplement any matching: the same rules that gate asset inserts and
// intents gate live egress, so the two layers can never disagree.
type scopeRuleGate struct {
	block []db.AssetInterceptRule
	allow []db.AssetInterceptRule
}

// NewScopeGate builds a ScopeGate from a task's split intercept rules (block =
// global ∪ task-level block, allow = task-level allowlist), as produced by
// db.(*AssetStore).TaskInterceptRulesSplit combined with
// db.(*DB).ListAssetInterceptRules.
//
// Semantics match EvaluateAssetGate exactly: a target hitting any enabled block
// rule is denied; if any allow rule is enabled, a target matching none is
// denied; otherwise it is permitted. When neither list has an enabled rule the
// gate is permissive, matching the product's existing prompt-layer behavior so
// enabling the proxy never silently strands an unconfigured install.
//
// The returned gate also implements DialGuard, so resolved IPs are checked
// against block rules at dial time.
func NewScopeGate(block, allow []db.AssetInterceptRule) ScopeGate {
	return &scopeRuleGate{block: block, allow: allow}
}

// Check classifies the (already canonicalized) target as an IP or a domain and
// passes the full request URL when the caller has one (plain-HTTP path), then
// defers the allow/deny decision to db.EvaluateAssetGate. rawURL is empty for
// CONNECT, where the path is encrypted and not visible to a forward proxy.
func (g *scopeRuleGate) Check(host string, _ int, rawURL string) Decision {
	var domains, ips, urls []string
	if ip := net.ParseIP(host); ip != nil {
		ips = []string{ip.String()}
	} else if host != "" {
		domains = []string{host}
	}
	if rawURL != "" {
		urls = []string{rawURL}
	}

	d := db.EvaluateAssetGate(g.block, g.allow, domains, ips, urls)
	return Decision{Allowed: d.Allowed, Reason: d.Reason}
}

// CheckResolvedIP implements DialGuard: it enforces ONLY block rules against the
// IP actually dialed, defeating DNS-rebinding / check-then-resolve bypasses. It
// passes no allow rules, so an in-scope domain resolving to a non-allowlisted
// (but un-blocked) address is still permitted; only a blocked IP/CIDR is
// rejected here.
func (g *scopeRuleGate) CheckResolvedIP(ip net.IP, _ int) Decision {
	d := db.EvaluateAssetGate(g.block, nil, nil, []string{ip.String()}, nil)
	return Decision{Allowed: d.Allowed, Reason: d.Reason}
}
