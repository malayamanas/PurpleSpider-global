package codescan

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// cloneAllowedSchemes are the git transports we permit. Local/ext transports are
// deliberately excluded: git's ext:: and file:: transports can run arbitrary
// commands, so a hostile clone URL could otherwise achieve code execution.
var cloneAllowedSchemes = map[string]bool{
	"https": true,
	"http":  true,
	"ssh":   true,
	"git":   true,
}

// ErrBadCloneURL is returned for a clone URL we refuse before invoking git.
var ErrBadCloneURL = errors.New("codescan: unsupported or unsafe clone URL")

// scpRe is the strict scp-style form user@host:path — one user with no '@'/':',
// a DNS host or a [bracketed IPv6] literal, then ':path'.
var scpRe = regexp.MustCompile(`^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):.+$`)

// urlCredsRe matches the userinfo of any scheme://userinfo@host URL. The authority
// body is greedy up to the LAST '@' before a path/space, so a password containing
// '@' (e.g. p@ss) is still fully redacted — a non-greedy class would stop at the
// first '@' and leak the remainder.
var urlCredsRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s]*@`)

// urlQueryRe strips the query string of any scheme://... URL (tokens are commonly
// passed as ?access_token=...), independently of whether the URL has userinfo.
var urlQueryRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s'"?]*)\?[^\s'"]*`)

// redactURLCreds removes embedded secrets (userinfo AND query) from git output
// before it is logged. It redacts the KNOWN clone URL exactly (blank userinfo and
// query, and blank the raw userinfo, decoded password and query values wherever
// they appear), then applies regex fallbacks for any other URL in the text —
// userinfo (greedy to the last '@') and query — regardless of whether userinfo is
// present.
func redactURLCreds(s, rawURL string) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
		san := *u
		if san.User != nil {
			san.User = url.User("[redacted]")
		}
		san.RawQuery = ""
		if full := strings.TrimSpace(rawURL); full != "" {
			s = strings.ReplaceAll(s, full, san.String())
		}
		if u.User != nil {
			if raw := u.User.String(); raw != "" {
				s = strings.ReplaceAll(s, raw, "[redacted]")
			}
			if pw, ok := u.User.Password(); ok && pw != "" {
				s = strings.ReplaceAll(s, pw, "[redacted]")
			}
		}
		if u.RawQuery != "" {
			s = strings.ReplaceAll(s, u.RawQuery, "[redacted]")
			for _, vs := range u.Query() {
				for _, v := range vs {
					if v != "" {
						s = strings.ReplaceAll(s, v, "[redacted]")
					}
				}
			}
		}
	}
	s = urlCredsRe.ReplaceAllString(s, "$1[redacted]@")
	s = urlQueryRe.ReplaceAllString(s, "$1?[redacted]")
	return s
}

// validateCloneURL enforces the transport allowlist and rejects option-injection
// and the ext:: command transport. scp-style "git@host:path" is accepted and
// mapped to ssh.
func validateCloneURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ErrBadCloneURL
	}
	if strings.HasPrefix(raw, "-") { // never let the URL be read as a git flag
		return ErrBadCloneURL
	}
	if strings.Contains(raw, "::") { // git's "transport::address" form (ext::, etc.)
		return ErrBadCloneURL
	}
	// scp-style: user@host:path (no scheme). Enforce a STRICT anchored form so our
	// host parse cannot differ from git's: exactly one user (no '@' or ':'), one
	// host (dns name or [ipv6]), then ':path'. This rejects multiple '@', a ':'
	// before the '@', and other shapes where cloneHost and git would disagree.
	if !strings.Contains(raw, "://") {
		if scpRe.MatchString(raw) {
			return nil // treated as ssh by git
		}
		return ErrBadCloneURL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ErrBadCloneURL
	}
	if !cloneAllowedSchemes[strings.ToLower(u.Scheme)] {
		return ErrBadCloneURL
	}
	if u.Host == "" {
		return ErrBadCloneURL
	}
	return nil
}

// isASCIIHost reports whether every byte of host is printable ASCII (no non-ASCII
// bytes that IDNA could normalise to a different name than our checks saw).
func isASCIIHost(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] < 0x21 || host[i] > 0x7e {
			return false
		}
	}
	return host != ""
}

// cloneHost extracts the hostname from a clone URL (scheme URLs and scp-style
// git@host:path), for the pre-clone SSRF check. Empty when it cannot be found.
func cloneHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			return u.Hostname()
		}
		return ""
	}
	if at := strings.LastIndex(raw, "@"); at >= 0 { // last '@', as git treats the authority
		rest := raw[at+1:]
		if strings.HasPrefix(rest, "[") { // [ipv6]:path — host is up to the matching ']'
			if end := strings.Index(rest, "]"); end > 0 {
				inner := rest[1:end]
				// A bracketed scp host must be a real IPv6 literal; anything else
				// (e.g. [2852039166:22]) is rejected by returning "" so Clone fails closed.
				if ip := net.ParseIP(inner); ip != nil && strings.Contains(inner, ":") {
					return inner
				}
			}
			return "" // unbalanced bracket or non-IPv6 content → no host
		}
		if c := strings.Index(rest, ":"); c >= 0 {
			rest = rest[:c]
		}
		return rest
	}
	return ""
}

// obfuscatedNumericHost reports whether host is a non-canonical numeric form that
// the system resolver may accept as an IP (so git connects there) while our
// ParseIP-based denylist does not recognise it — a parser differential. It flags a
// bare decimal integer (e.g. 2852039166 == 169.254.169.254) and 0x-hex labels. A
// canonical IP literal (ParseIP succeeds) is fine: the resolve step denylists it.
func obfuscatedNumericHost(host string) bool {
	h := strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if h == "" || net.ParseIP(h) != nil {
		return false // canonical IP literal: the resolve + denylist step handles it
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if strings.HasPrefix(strings.ToLower(l), "0x") { // hex label, e.g. 0x7f.0.0.1
			return true
		}
	}
	// A non-canonical host whose LAST label is all digits is an obfuscated IPv4
	// form the system resolver may accept (2852039166, 127.1, 0177.0.0.1) but our
	// ParseIP denylist would not — reject it. A real hostname ends in an
	// alphabetic TLD label, so this does not catch legitimate names.
	last := labels[len(labels)-1]
	if last == "" {
		return false
	}
	for _, r := range last {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// cloudMetadataIPs are well-known instance-metadata endpoints that are never a
// legitimate clone target (link-local 169.254.169.254 is already covered below;
// these add the non-link-local ones used by some clouds).
var cloudMetadataIPs = []net.IP{
	net.ParseIP("169.254.169.254"), // AWS/GCP/Azure IPv4
	net.ParseIP("fd00:ec2::254"),   // AWS IPv6
	net.ParseIP("100.100.100.200"), // Alibaba Cloud
}

// nat64Prefix is the well-known NAT64 prefix; such an address embeds an IPv4 in
// its low 32 bits, which must be checked too.
var nat64Prefix = func() *net.IPNet { _, n, _ := net.ParseCIDR("64:ff9b::/96"); return n }()

// isBlockedCloneIP reports whether ip must not be a clone target. It blocks
// link-local (incl. 169.254.169.254 metadata and fe80::/10), the named
// non-link-local cloud-metadata endpoints, the unspecified and multicast
// addresses, a nil (unparseable) ip, and NAT64-embedded forms of any of these.
// RFC1918 private ranges are intentionally allowed — internal git servers are
// legitimate grey-box targets. This denylist is a best-effort pre-flight check:
// it cannot defeat DNS rebinding or a redirect to a fresh host, which only
// connect-time enforcement in the egress proxy (P3b step 3) can.
func isBlockedCloneIP(ip net.IP) bool {
	if ip == nil {
		return true // fail closed on an unparseable address
	}
	if nat64Prefix != nil && nat64Prefix.Contains(ip) {
		if v4 := net.IPv4(ip[12], ip[13], ip[14], ip[15]); v4 != nil {
			return isBlockedCloneIP(v4)
		}
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, m := range cloudMetadataIPs {
		if m != nil && ip.Equal(m) {
			return true
		}
	}
	return false
}

// Clone shallow-clones a validated git URL into dstDir (which must not already
// exist) and opens it read-only. Git hooks are disabled, submodules are not
// fetched, and the local/ext transports are refused, so neither the clone nor a
// later read executes repository-controlled code. The .git directory is removed
// after a successful clone, so no VCS metadata — and in particular no credentials
// embedded in the remote URL — is persisted where the agent's file tools could
// read it; what remains is a plain source snapshot. The context bounds the clone.
//
// Network egress is NOT contained here: the host the URL names is reached
// directly. Grey-box review legitimately targets internal git servers on private
// addresses, so this intentionally does not block private/loopback ranges; proper
// per-task egress containment (routing the clone through the task scope proxy and
// blocking cloud-metadata endpoints) is the deferred per-task sandbox (P3b step 3).
// The clone URL is supplied by the authenticated operator, not an external actor.
func Clone(ctx context.Context, rawURL, dstDir string) (*Repo, error) {
	if err := validateCloneURL(rawURL); err != nil {
		return nil, err
	}
	if strings.TrimSpace(dstDir) == "" {
		return nil, errors.New("codescan: empty clone destination")
	}
	if _, err := os.Stat(dstDir); err == nil {
		return nil, fmt.Errorf("codescan: clone destination already exists: %s", dstDir)
	}

	// Best-effort SSRF guard: refuse a host that resolves to a blocked address
	// (link-local incl. metadata, named cloud-metadata endpoints, unspecified,
	// multicast, NAT64-embedded forms) — see isBlockedCloneIP — without blocking
	// RFC1918 private ranges, since grey-box review legitimately targets internal
	// git servers. Redirects are disabled below so a vetted host can't bounce to an
	// unvetted one. This is NOT airtight (DNS rebinding can resolve differently for
	// git's own connect); true containment is connect-time enforcement in the
	// per-task egress proxy (P3b step 3). Resolution failure is not fatal — git
	// will fail to connect anyway — but an empty host is rejected.
	host := cloneHost(rawURL)
	if host == "" {
		return nil, ErrBadCloneURL // fail closed: a clone target must have a host
	}
	if !isASCIIHost(host) {
		// Require punycode on the wire: a raw-Unicode host could normalise (IDNA)
		// to a different name at resolve time than our ASCII checks see.
		return nil, ErrBadCloneURL
	}
	if obfuscatedNumericHost(host) {
		return nil, ErrBadCloneURL // obfuscated numeric IP form the resolver may accept
	}
	if ips, lerr := net.LookupIP(host); lerr == nil {
		for _, ip := range ips {
			if isBlockedCloneIP(ip) {
				return nil, fmt.Errorf("codescan: refusing to clone from blocked address %s", ip)
			}
		}
	}

	cmd := exec.CommandContext(ctx, "git",
		"-c", "core.hooksPath=/dev/null", // no repo-supplied hooks run
		"-c", "protocol.ext.allow=never", // block the ext:: command transport
		"-c", "protocol.file.allow=never", // block file:: / local shortcut abuse
		"-c", "http.followRedirects=false", // a vetted host must not redirect to a new (unvetted) one
		"-c", "credential.helper=", // no credential helpers
		"clone", "--depth", "1", "--single-branch", "--no-tags",
		"--", rawURL, dstDir, // "--" ends options so the URL can't be read as a flag
	)
	// Minimal, non-interactive environment: never prompt for credentials, never
	// leak the parent process's git identity/config beyond what git needs.
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"GCM_INTERACTIVE=never",
	)
	// Capture output only for the server log, never for the returned error: git's
	// output can echo the clone URL, which may carry embedded credentials.
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(dstDir)
		log.Printf("[codescan] git clone failed (dst=%s): %v: %s", dstDir, err, redactURLCreds(strings.TrimSpace(string(out)), rawURL))
		return nil, errors.New("codescan: git clone failed (see server log for detail)")
	}
	// Strip VCS metadata: .git/config persists the remote URL (possibly
	// credentialed) and the tree holds hooks/packs the tools never need. Removing
	// it leaves a plain source snapshot — no credentials on disk, nothing the
	// agent's generic file tools or a task archive could harvest.
	if err := os.RemoveAll(filepath.Join(dstDir, ".git")); err != nil {
		_ = os.RemoveAll(dstDir)
		return nil, fmt.Errorf("codescan: post-clone cleanup failed: %w", err)
	}
	return Open(dstDir)
}
