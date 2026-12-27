package sandbox

import (
	"net"
	"testing"

	"github.com/malayamanas/PurpleSpider-global/db"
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

func TestScopeGateAllowlistNotBypassedByURL(t *testing.T) {
	// The allowlist authorizes only in-scope.example (a host rule). A request to
	// an out-of-scope host whose URL merely *mentions* the allowed host (query,
	// path, userinfo) must NOT be authorized.
	allow := []db.AssetInterceptRule{rule("exact_domain", "in-scope.example", "allow")}
	g := NewScopeGate(nil, allow)

	bypass := []string{
		"http://evil.example/?x=in-scope.example",
		"http://evil.example/in-scope.example",
		"http://in-scope.example@evil.example/",
	}
	for _, raw := range bypass {
		if d := g.Check("evil.example", 80, raw); d.Allowed {
			t.Errorf("URL %q must not authorize out-of-scope host evil.example", raw)
		}
	}
	// The genuinely in-scope host is still allowed by the host rule.
	if d := g.Check("in-scope.example", 443, "https://in-scope.example/"); !d.Allowed {
		t.Errorf("in-scope host should be allowed, got %+v", d)
	}
}

func TestScopeGateURLAllowRuleFailsClosed(t *testing.T) {
	// A URL-typed ALLOW rule is not honored for egress: it must not authorize —
	// not even the host it names (no synthesized-URL substring matching), and
	// certainly not a crafted suffix host. The allowlist being present means
	// non-matching targets are denied (fail closed).
	allow := []db.AssetInterceptRule{rule("fuzzy_url", "in-scope.example", "allow")}
	g := NewScopeGate(nil, allow)

	for _, host := range []string{"in-scope.example", "in-scope.example.evil.com", "evil.com"} {
		if d := g.Check(host, 443, "https://"+host+"/"); d.Allowed {
			t.Errorf("url-typed allow rule must not authorize %q (fail closed), got allowed", host)
		}
	}
}

func TestScopeGateExactURLBlockDefaultPort(t *testing.T) {
	// Default-port handling must not create a block-rule mismatch: a port-less
	// exact_url block rule must match a request carrying the explicit default
	// port, and vice versa.
	portless := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example/path", "")}, nil)
	if d := portless.Check("app.example", 80, "http://app.example:80/path"); d.Allowed {
		t.Errorf("port-less block rule should match explicit-:80 request")
	}
	explicit := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example:80/path", "")}, nil)
	if d := explicit.Check("app.example", 80, "http://app.example/path"); d.Allowed {
		t.Errorf("explicit-:80 block rule should match port-less request")
	}
	httpsRule := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "https://app.example/path", "")}, nil)
	if d := httpsRule.Check("app.example", 443, "https://app.example:443/path"); d.Allowed {
		t.Errorf("port-less https block rule should match explicit-:443 request")
	}
}

func TestScopeGateConnectURLBlockRuleBites(t *testing.T) {
	// A host-level fuzzy_url block rule must deny a CONNECT (where the handler
	// synthesizes https://host[:port]/) even though the path is invisible.
	block := []db.AssetInterceptRule{rule("fuzzy_url", "blocked.example", "")}
	g := NewScopeGate(block, nil)
	if d := g.Check("blocked.example", 443, "https://blocked.example:443/"); d.Allowed {
		t.Errorf("CONNECT to a URL-blocked host must be denied, got allowed")
	}
}

func TestScopeGateURLBlockEncodingNormalized(t *testing.T) {
	// A block rule on a path must bite through percent-encoding and dot-segment
	// obfuscation.
	block := []db.AssetInterceptRule{rule("fuzzy_url", "/admin", "")}
	g := NewScopeGate(block, nil)
	obfuscated := []string{
		"http://app.example/%61dmin",         // percent-encoded 'a'
		"http://app.example/public/../admin", // dot segment
		"http://app.example//admin",          // duplicate slash
		"http://user:pw@app.example/admin#x", // userinfo + fragment
	}
	for _, raw := range obfuscated {
		if d := g.Check("app.example", 80, raw); d.Allowed {
			t.Errorf("block rule should bite through obfuscation in %q", raw)
		}
	}
}

func TestScopeGateURLBlockEncodedRulePattern(t *testing.T) {
	// A canonically percent-encoded block rule must match a decoded request, and
	// a decoded rule must match an encoded request (both forms are emitted).
	encRule := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example/a%20b", "")}, nil)
	if d := encRule.Check("app.example", 80, "http://app.example/a b"); d.Allowed {
		t.Errorf("encoded block rule should match a decoded request")
	}
	decRule := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example/a b", "")}, nil)
	if d := decRule.Check("app.example", 80, "http://app.example/a%20b"); d.Allowed {
		t.Errorf("decoded block rule should match an encoded request")
	}
}

func TestScopeGateURLBlockTrailingSlash(t *testing.T) {
	// A block rule written with or without a trailing slash must match a request
	// written the other way.
	slashRule := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example/dir/", "")}, nil)
	if d := slashRule.Check("app.example", 80, "http://app.example/dir"); d.Allowed {
		t.Errorf("trailing-slash rule should match a slash-less request")
	}
	noSlashRule := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example/dir", "")}, nil)
	if d := noSlashRule.Check("app.example", 80, "http://app.example/dir/"); d.Allowed {
		t.Errorf("slash-less rule should match a trailing-slash request")
	}
}

func TestScopeGateURLBlockMalformedQueryLenient(t *testing.T) {
	// A malformed escape in one query parameter must not shield a block term
	// hidden (encoded) in another: %73ecret -> "secret", while bad=%ZZ stays
	// literal instead of failing the whole decode.
	g := NewScopeGate([]db.AssetInterceptRule{rule("fuzzy_url", "secret", "")}, nil)
	if d := g.Check("app.example", 80, "http://app.example/?q=%73ecret&bad=%ZZ"); d.Allowed {
		t.Errorf("lenient per-component decode should expose the encoded block term")
	}
}

func TestScopeGateURLBlockExplicitPortEncodedPath(t *testing.T) {
	// handleHTTP pins the outbound host via net.JoinHostPort, so the gate sees an
	// explicit :80. A port-less, canonically-encoded block rule must still match.
	g := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example/a%20b", "")}, nil)
	for _, raw := range []string{
		"http://app.example:80/a%20b", // encoded, explicit default port
		"http://app.example:80/a b",   // decoded, explicit default port
	} {
		if d := g.Check("app.example", 80, raw); d.Allowed {
			t.Errorf("explicit-:80 request %q should match the encoded block rule", raw)
		}
	}
}

func TestScopeGateURLBlockQuerySpaceEncodings(t *testing.T) {
	// A space in a query must match whether the request (or the rule) uses '+'
	// or '%20', via the emitted re-encodings.
	spaceRule := NewScopeGate([]db.AssetInterceptRule{rule("fuzzy_url", "a b", "")}, nil)
	for _, raw := range []string{"http://app.example/?x=a+b", "http://app.example/?x=a%20b"} {
		if d := spaceRule.Check("app.example", 80, raw); d.Allowed {
			t.Errorf("space-containing rule should match %q", raw)
		}
	}
	plusRule := NewScopeGate([]db.AssetInterceptRule{rule("fuzzy_url", "a+b", "")}, nil)
	if d := plusRule.Check("app.example", 80, "http://app.example/?x=a%20b"); d.Allowed {
		t.Errorf("'+'-written rule should match a %%20 request via re-encoding")
	}
}

func TestScopeGateURLBlockCanonicalPathEncoding(t *testing.T) {
	// An exact_url block rule with an encoded path must match requests that
	// encode the same path differently: %2f vs %2F, a %61-encoded letter, and a
	// /./ dot segment — both sides reduced to one canonical form.
	g := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example/api%2Fadmin", "")}, nil)
	for _, raw := range []string{
		"http://app.example/api%2fadmin",    // lowercase hex
		"http://app.example/api%2Fadmin",    // exact
		"http://app.example/%61pi%2Fadmin",  // %61 = 'a'
		"http://app.example/./api%2Fadmin",  // dot segment
		"http://app.example:80/api%2fadmin", // explicit default port, as handleHTTP pins
	} {
		if d := g.Check("app.example", 80, raw); d.Allowed {
			t.Errorf("request %q should match the canonical exact_url block rule", raw)
		}
	}
	// A genuinely different path must still be allowed.
	if d := g.Check("app.example", 80, "http://app.example/api/other"); !d.Allowed {
		t.Errorf("unrelated path should be allowed, got %+v", d)
	}
}

func TestScopeGateURLBlockCanonicalQueryEncoding(t *testing.T) {
	// exact_url rule with an encoded-space query matches +/%20 request forms.
	spaceRule := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example/s?q=a%20b", "")}, nil)
	for _, raw := range []string{
		"http://app.example/s?q=a+b",
		"http://app.example/s?q=a%20b",
	} {
		if d := spaceRule.Check("app.example", 80, raw); d.Allowed {
			t.Errorf("request %q should match the canonical query block rule", raw)
		}
	}
	// fuzzy_url rule with an encoded '=' (%3D) matches the decoded request.
	eqRule := NewScopeGate([]db.AssetInterceptRule{rule("fuzzy_url", "a=b", "")}, nil)
	if d := eqRule.Check("app.example", 80, "http://app.example/?x=a%3Db"); d.Allowed {
		t.Errorf("%%3D-encoded '=' should match a fuzzy 'a=b' rule")
	}
}

func TestScopeGateURLBlockCanonicalWithAppendedQuery(t *testing.T) {
	// A pathy exact_url block rule must still match when the request appends an
	// arbitrary query (canonical base is emitted with and without query).
	g := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://app.example/api%2Fadmin", "")}, nil)
	for _, raw := range []string{
		"http://app.example/api%2fadmin?x=1",
		"http://app.example/./api%2Fadmin?a=b&c=d",
		"http://app.example:80/%61pi%2Fadmin?z=9",
	} {
		if d := g.Check("app.example", 80, raw); d.Allowed {
			t.Errorf("appended query must not bypass the path block rule: %q", raw)
		}
	}
}

func TestScopeGateURLBlockReservedCharFullyDecoded(t *testing.T) {
	// Reserved-char encodings must match their decoded forms via the
	// fully-decoded rule copy: %40<->@, %3A<->:, %2F<->/.
	cases := []struct{ rulePat, reqRaw string }{
		{"http://app.example/u%40x", "http://app.example/u@x"},
		{"http://app.example/u@x", "http://app.example/u%40x"},
		{"http://app.example/a%3Ab", "http://app.example/a:b"},
		{"http://app.example/a%2Fb", "http://app.example/a/b"},
	}
	for _, c := range cases {
		g := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", c.rulePat, "")}, nil)
		if d := g.Check("app.example", 80, c.reqRaw); d.Allowed {
			t.Errorf("rule %q should match request %q via full decode", c.rulePat, c.reqRaw)
		}
	}
}

func TestScopeGateURLBlockHostCanonicalization(t *testing.T) {
	// Rule and request must share host normalization (case, trailing dot, IDNA).
	g := NewScopeGate([]db.AssetInterceptRule{rule("exact_url", "http://APP.EXAMPLE./path", "")}, nil)
	if d := g.Check("app.example", 80, "http://app.example/path"); d.Allowed {
		t.Errorf("uppercase/trailing-dot rule host should match the canonical request host")
	}
}

func TestScopeGateUnspecifiedDenied(t *testing.T) {
	g := NewScopeGate(nil, nil).(*scopeRuleGate)
	if d := g.Check("0.0.0.0", 80, ""); d.Allowed {
		t.Errorf("0.0.0.0 must be denied even with no rules")
	}
	if d := g.CheckResolvedIP(net.ParseIP("0.0.0.0"), 80); d.Allowed {
		t.Errorf("CheckResolvedIP must deny the unspecified address")
	}
	if d := g.CheckResolvedIP(net.ParseIP("::"), 80); d.Allowed {
		t.Errorf("CheckResolvedIP must deny the unspecified v6 address")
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
