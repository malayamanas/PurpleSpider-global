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
//   - ALLOW is matched against the canonical host / IP ONLY — never any URL,
//     not even one synthesized from the host. Feeding a URL to the substring
//     matcher is an authorization-bypass surface in two ways: attacker URL text
//     (http://evil/?x=in-scope) could satisfy a fuzzy_url allow rule, and even a
//     host-anchored synthesized URL lets a crafted suffix host
//     (in-scope.example.evil.com) substring-match a fuzzy_url allow rule. So
//     URL-typed *allow* rules are NOT honored for egress — only
//     domain/ip/cidr allow rules are. If a task's allowlist contains only
//     URL-typed rules, egress is DENIED (fail closed), never opened.
//   - BLOCK is matched against the host / IP AND normalized URL variants, so a
//     block rule bites even through encoding tricks. This fails closed too:
//     more ways to match a blocklist can only deny, never authorize.
//
// Host matching uses db's existing semantics unchanged, including the substring
// behavior of fuzzy_domain/fuzzy_ip rules — identical to the prompt layer, so
// the two layers never disagree. Operators who need strict host boundaries use
// exact_domain / cidr rules, exactly as at the prompt layer.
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

// defaultPortFor returns the default TCP port string for a scheme, or "".
func defaultPortFor(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}

// bracketHost wraps an IPv6 literal in [] for use in a URL authority.
func bracketHost(h string) string {
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

// lenientUnescape decodes every valid %XX sequence and leaves malformed escapes
// literal, so a single bad byte cannot make the whole string fail to decode (the
// fail-open that strict url.QueryUnescape would cause). When plusAsSpace is true
// a '+' decodes to a space (query semantics); otherwise it is kept literal.
func lenientUnescape(s string, plusAsSpace bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+3 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		if s[i] == '+' && plusAsSpace {
			b.WriteByte(' ')
			i++
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// lenientQueryDecode decodes each &-separated, =-split query component with
// lenientUnescape so a malformed escape in one parameter cannot shield a block
// term hidden in another. plusAsSpace selects '+' handling.
func lenientQueryDecode(raw string, plusAsSpace bool) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, p := range parts {
		kv := strings.SplitN(p, "=", 2)
		for j := range kv {
			kv[j] = lenientUnescape(kv[j], plusAsSpace)
		}
		parts[i] = strings.Join(kv, "=")
	}
	return strings.Join(parts, "&")
}

// queryForms returns the "?..."-prefixed query variants to match a block rule
// against (plus "" for no query): the literal query, a space-decoded form, a
// '+'-preserving decoded form, and — when the decoded form contains spaces —
// both the '+' and '%20' re-encodings. All are additive / fail-closed.
func queryForms(raw string) []string {
	out := []string{""}
	if raw == "" {
		return out
	}
	seen := map[string]bool{"": true}
	add := func(s string) {
		q := "?" + s
		if s != "" && !seen[q] {
			seen[q] = true
			out = append(out, q)
		}
	}
	add(raw)
	decSpace := lenientQueryDecode(raw, true)
	add(decSpace)
	add(lenientQueryDecode(raw, false)) // '+' preserved
	if strings.Contains(decSpace, " ") {
		add(strings.ReplaceAll(decSpace, " ", "+"))
		add(strings.ReplaceAll(decSpace, " ", "%20"))
	}
	return out
}

// authorityForms returns the host-authority strings to match against. When the
// request port is absent or the scheme default, BOTH the port-less and
// explicit-default-port forms are emitted so a block rule written either way
// still matches; a non-default port is emitted as-is.
func authorityForms(hostOnly, defPort, port string) []string {
	if port == "" || port == defPort {
		out := []string{hostOnly}
		if defPort != "" {
			out = append(out, hostOnly+":"+defPort)
		}
		return out
	}
	return []string{hostOnly + ":" + port}
}

// pathForms returns the cleaned path in both its decoded and canonically
// re-encoded forms, each with and without a trailing slash (for non-root paths),
// so a block rule matches regardless of how its pattern is written.
func pathForms(cleanPath string) []string {
	decoded := cleanPath
	encoded := (&url.URL{Path: cleanPath}).EscapedPath()
	set := map[string]bool{}
	var out []string
	addP := func(p string) {
		if p != "" && !set[p] {
			set[p] = true
			out = append(out, p)
		}
	}
	for _, p := range []string{decoded, encoded} {
		addP(p)
		if p != "/" {
			if strings.HasSuffix(p, "/") {
				addP(strings.TrimRight(p, "/"))
			} else {
				addP(p + "/")
			}
		}
	}
	return out
}

// blockURLCandidates returns normalized variants of rawURL for blocklist
// matching, so encoding tricks (userinfo, fragment, percent-encoding, dot
// segments, duplicate slashes, trailing query, default-port presence/absence)
// cannot slip a URL past a block rule. Every candidate can only ADD a match, so
// a rich candidate set is strictly fail-closed. Returns nil when rawURL is "".
func blockURLCandidates(rawURL string) []string {
	if rawURL == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(rawURL)

	u, err := url.Parse(rawURL)
	if err != nil {
		return out
	}
	u.User = nil

	// Fully decoded path, dot-segment and duplicate-slash normalized.
	escPath := u.EscapedPath()
	decPath := u.Path
	if dec, err := url.PathUnescape(escPath); err == nil {
		decPath = dec
	}
	cleanPath := path.Clean("/" + strings.TrimLeft(decPath, "/"))

	// Path forms: canonical decoded/encoded with both slash variants, plus the
	// request's original escaped path and its uncleaned decoded form, so a rule
	// written against any of them matches. Deduped by the per-authority loop.
	paths := pathForms(cleanPath)
	for _, extra := range []string{escPath, decPath} {
		if extra != "" {
			paths = append(paths, extra)
		}
	}

	scheme := strings.ToLower(u.Scheme)
	defPort := defaultPortFor(scheme)
	hostOnly := bracketHost(u.Hostname())
	queries := queryForms(u.RawQuery)

	// Product of {authority forms} × {path forms} × {query forms}. Every extra
	// candidate can only ADD a block match, so the rich set is strictly
	// fail-closed.
	for _, a := range authorityForms(hostOnly, defPort, u.Port()) {
		base := scheme + "://" + a
		for _, p := range paths {
			for _, q := range queries {
				add(base + p + q)
			}
		}
	}
	return out
}

// Check denies if any block rule matches (host/IP or normalized request URL),
// otherwise applies the allowlist to the host/IP ONLY (never a URL — see the
// type comment). rawURL is the full request URL on the plain-HTTP path, a
// synthesized https://host[:port]/ on CONNECT, or "" if unavailable.
func (g *scopeRuleGate) Check(host string, _ int, rawURL string) Decision {
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return Decision{Allowed: false, Reason: "unspecified address is not a valid target"}
	}
	domains, ips := hostCandidates(host)

	// Block pass: host/IP + normalized request-URL variants. allow=nil so this
	// denies only on a block match.
	if d := db.EvaluateAssetGate(g.block, nil, domains, ips, blockURLCandidates(rawURL)); !d.Allowed {
		return Decision{Allowed: false, Reason: d.Reason}
	}
	// Allow pass: host/IP ONLY (no URL candidates). block=nil so this denies
	// only when an allowlist exists and the host/IP matches none.
	d := db.EvaluateAssetGate(nil, g.allow, domains, ips, nil)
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
