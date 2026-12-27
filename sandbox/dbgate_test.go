package sandbox

import (
	"net"
	"testing"

	"github.com/Autumn-27/PurpleSpider/db"
)

func rule(kind, pattern, action string) db.AssetInterceptRule {
	return db.AssetInterceptRule{Enabled: true, Kind: kind, Pattern: pattern, Action: action}
}

func TestScopeGateAllowlistSemantics(t *testing.T) {
	// Allow only target.example (and its exact host); everything else denied once
	// an allow rule is enabled.
	allow := []db.AssetInterceptRule{rule("exact_domain", "target.example", "allow")}

	g := NewScopeGate(nil, allow)

	if d := g.Check("target.example", 443, ""); !d.Allowed {
		t.Errorf("in-scope domain should be allowed, got %+v", d)
	}
	if d := g.Check("evil.example", 443, ""); d.Allowed {
		t.Errorf("out-of-scope domain should be denied once an allowlist exists")
	}
}

func TestScopeGateBlockTakesPrecedence(t *testing.T) {
	block := []db.AssetInterceptRule{rule("cidr", "10.0.0.0/24", "")}
	allow := []db.AssetInterceptRule{rule("exact_ip", "10.0.0.5", "allow")}

	g := NewScopeGate(block, allow)

	// Blocked CIDR wins even though the IP is also on the allowlist.
	if d := g.Check("10.0.0.5", 80, ""); d.Allowed {
		t.Errorf("blocked CIDR must take precedence over allow, got allowed")
	}
}

func TestScopeGatePermissiveWhenUnconfigured(t *testing.T) {
	g := NewScopeGate(nil, nil)
	if d := g.Check("anything.example", 443, ""); !d.Allowed {
		t.Errorf("no rules should be permissive (matches prompt-layer gate), got %+v", d)
	}
	if d := g.Check("10.9.9.9", 22, ""); !d.Allowed {
		t.Errorf("no rules should permit IPs too, got %+v", d)
	}
}

func TestScopeGateIPClassifiedFromDomain(t *testing.T) {
	// A fuzzy_domain allow rule must not accidentally match an IP target.
	allow := []db.AssetInterceptRule{rule("fuzzy_domain", "example", "allow")}
	g := NewScopeGate(nil, allow)
	if d := g.Check("203.0.113.9", 443, ""); d.Allowed {
		t.Errorf("IP target should not match a fuzzy_domain allow rule")
	}
}

func TestScopeGateURLBlockRuleMatches(t *testing.T) {
	// A fuzzy_url block rule must bite when the full URL is passed (the HTTP
	// path), not be silently fail-open as it was with a fabricated host:port.
	block := []db.AssetInterceptRule{rule("fuzzy_url", "/internal/admin", "")}
	g := NewScopeGate(block, nil)

	if d := g.Check("app.example", 443, "https://app.example/internal/admin"); d.Allowed {
		t.Errorf("fuzzy_url block rule should deny a matching URL, got allowed")
	}
	// A different path on the same host is unaffected.
	if d := g.Check("app.example", 443, "https://app.example/public"); !d.Allowed {
		t.Errorf("non-matching URL should be allowed, got %+v", d)
	}
}

func TestScopeGateCheckResolvedIPEnforcesBlockOnly(t *testing.T) {
	// A domain allowlist plus an IP block: the resolved-IP guard must deny a
	// blocked address WITHOUT re-applying the (domain) allowlist, so an in-scope
	// domain resolving to a non-allowlisted-but-unblocked IP is still permitted.
	block := []db.AssetInterceptRule{rule("cidr", "169.254.0.0/16", "")}
	allow := []db.AssetInterceptRule{rule("exact_domain", "target.example", "allow")}
	g := NewScopeGate(block, allow).(DialGuard)

	if d := g.CheckResolvedIP(net.ParseIP("169.254.169.254"), 80); d.Allowed {
		t.Errorf("link-local metadata IP must be blocked at dial, got allowed")
	}
	if d := g.CheckResolvedIP(net.ParseIP("203.0.113.9"), 443); !d.Allowed {
		t.Errorf("un-blocked IP must pass the dial guard (allowlist not re-applied), got %+v", d)
	}
}
