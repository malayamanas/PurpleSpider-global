package codescan

import (
	"context"
	"path/filepath"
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
	}
	for _, u := range bad {
		if err := validateCloneURL(u); err == nil {
			t.Errorf("validateCloneURL(%q) = nil, want error", u)
		}
	}
}

func TestCloneRejectsBadURLBeforeExec(t *testing.T) {
	// Must fail on validation, never invoke git. (Network clones are covered
	// manually — a test suite must not depend on egress.)
	for _, u := range []string{"ext::sh -c id", "file:///etc/passwd", "-oProxyCommand=evil"} {
		if _, err := Clone(context.Background(), u, filepath.Join(t.TempDir(), "x")); err != ErrBadCloneURL {
			t.Errorf("Clone(%q) = %v, want ErrBadCloneURL", u, err)
		}
	}
}
