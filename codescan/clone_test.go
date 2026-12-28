package codescan

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateCloneURL(t *testing.T) {
	ok := []string{
		"https://github.com/org/repo.git",
		"http://example.com/r.git",
		"ssh://git@host/org/repo.git",
		"git://host/repo.git",
		"git@github.com:org/repo.git", // scp-style
	}
	for _, u := range ok {
		if err := validateCloneURL(u); err != nil {
			t.Errorf("validateCloneURL(%q) = %v, want nil", u, err)
		}
	}
	bad := []string{
		"",
		"file:///etc/passwd",
		"ext::sh -c 'id'",
		"-oProxyCommand=evil",
		"/local/path", // local paths go through Open, not Clone
		"ftp://host/x",
		"https://", // no host
		// scp-style parser differentials: a ':' before '@', and multiple '@'.
		"a:b@host:path",
		"u@h1@h2:path",
		"nouser-no-colon",
	}
	for _, u := range bad {
		if err := validateCloneURL(u); err == nil {
			t.Errorf("validateCloneURL(%q) = nil, want error", u)
		}
	}
}

func TestRedactURLCreds(t *testing.T) {
	cases := []struct{ in, raw, want string }{
		{"fatal: could not read from https://alice:s3cr3t@github.com/o/r.git", "https://alice:s3cr3t@github.com/o/r.git", "fatal: could not read from https://[redacted]@github.com/o/r.git"},
		// Password containing '@' must be fully redacted (greedy to the last '@').
		{"err: https://u:p@ss@host/x.git failed", "https://u:p%40ss@host/x.git", "err: https://[redacted]@host/x.git failed"},
		{"no url here", "", "no url here"},
		{"https://tok@gitlab.int/x.git", "https://tok@gitlab.int/x.git", "https://[redacted]@gitlab.int/x.git"},
		// Query-carried token with NO userinfo must still be redacted: the known-URL
		// path rewrites the exact URL with its query dropped.
		{"fatal: https://gitlab.int/x.git?access_token=s3cr3t denied", "https://gitlab.int/x.git?access_token=s3cr3t", "fatal: https://gitlab.int/x.git denied"},
		// Fallback regex strips a query from any other URL in the text (raw unknown).
		{"other https://h/r?tok=abc here", "", "other https://h/r?[redacted] here"},
	}
	for _, c := range cases {
		if got := redactURLCreds(c.in, c.raw); got != c.want {
			t.Errorf("redactURLCreds(%q) = %q, want %q", c.in, got, c.want)
		}
		if strings.Contains(redactURLCreds(c.in, c.raw), "s3cr3t") {
			t.Errorf("password leaked for %q", c.in)
		}
	}
}

func TestCloneHostAndBlockedIP(t *testing.T) {
	hosts := map[string]string{
		"https://github.com/o/r.git":  "github.com",
		"ssh://git@gitlab.int:22/o/r": "gitlab.int",
		"git@github.com:o/r.git":      "github.com",
		"https://169.254.169.254/x":   "169.254.169.254",
		"git@[2001:db8::1]:o/r.git":   "2001:db8::1", // bracketed IPv6 scp
	}
	for u, want := range hosts {
		if got := cloneHost(u); got != want {
			t.Errorf("cloneHost(%q)=%q, want %q", u, got, want)
		}
	}
	blocked := []string{
		"169.254.169.254",    // AWS/GCP/Azure metadata (link-local)
		"169.254.0.1",        // link-local
		"fe80::1",            // IPv6 link-local
		"fd00:ec2::254",      // AWS IPv6 metadata
		"100.100.100.200",    // Alibaba metadata
		"0.0.0.0",            // unspecified
		"::",                 // unspecified v6
		"224.0.0.1",          // multicast
		"64:ff9b::a9fe:a9fe", // NAT64-embedded 169.254.169.254
	}
	for _, s := range blocked {
		if !isBlockedCloneIP(net.ParseIP(s)) {
			t.Errorf("isBlockedCloneIP(%s) = false, want true", s)
		}
	}
	if !isBlockedCloneIP(nil) {
		t.Error("isBlockedCloneIP(nil) must fail closed (true)")
	}
	// Obfuscated numeric hosts (resolver may accept, our ParseIP doesn't) are rejected.
	for _, h := range []string{"2852039166", "0x7f.0.0.1", "0xA9FEA9FE", "127.1", "0177.0.0.1"} {
		if !obfuscatedNumericHost(h) {
			t.Errorf("obfuscatedNumericHost(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"github.com", "gitlab.internal", "example123.com", "host.local"} {
		if obfuscatedNumericHost(h) {
			t.Errorf("obfuscatedNumericHost(%q) = true, want false", h)
		}
	}
	allowed := []string{"10.0.0.1", "192.168.1.10", "172.16.0.1", "8.8.8.8"}
	for _, s := range allowed {
		if isBlockedCloneIP(net.ParseIP(s)) {
			t.Errorf("isBlockedCloneIP(%s) = true, want false (private/public are allowed)", s)
		}
	}
}

func TestCloneRejectsBadURLBeforeExec(t *testing.T) {
	// Must fail on validation, never invoke git. (Network clones are covered
	// manually — a test suite must not depend on egress.)
	bad := []string{
		"ext::sh -c id", "file:///etc/passwd", "-oProxyCommand=evil",
		// Obfuscated numeric host must be rejected by Clone before any git exec.
		"https://2852039166/r.git", "https://0x7f.0.0.1/r.git",
		// Bracketed scp host that is not a real IPv6 literal → empty host → refused.
		"git@[2852039166:22]:o/r.git",
		// Non-ASCII (raw Unicode) host → require punycode → refused.
		"https://ехample.com/r.git",
	}
	for _, u := range bad {
		if _, err := Clone(context.Background(), u, filepath.Join(t.TempDir(), "x")); err != ErrBadCloneURL {
			t.Errorf("Clone(%q) = %v, want ErrBadCloneURL", u, err)
		}
	}
}
