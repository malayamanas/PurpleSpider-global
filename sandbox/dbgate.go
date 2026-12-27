package sandbox

import (
	"net"
	"strconv"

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
func NewScopeGate(block, allow []db.AssetInterceptRule) ScopeGate {
	return &scopeRuleGate{block: block, allow: allow}
}

// Check classifies the target as an IP or a domain (the proxy also offers the
// host:port form as a URL candidate so exact_url/fuzzy_url rules can match) and
// defers the allow/deny decision to db.EvaluateAssetGate.
func (g *scopeRuleGate) Check(host string, port int) Decision {
	var domains, ips, urls []string
	if ip := net.ParseIP(host); ip != nil {
		ips = []string{ip.String()}
	} else if host != "" {
		domains = []string{host}
	}
	if host != "" {
		if port > 0 {
			urls = []string{net.JoinHostPort(host, strconv.Itoa(port))}
		} else {
			urls = []string{host}
		}
	}

	d := db.EvaluateAssetGate(g.block, g.allow, domains, ips, urls)
	return Decision{Allowed: d.Allowed, Reason: d.Reason}
}
