package codescan

import (
	"context"
	"errors"
	"fmt"
	"log"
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

// urlCredsRe matches the userinfo (user[:password]@) of any scheme://...@host URL.
var urlCredsRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s'"]*@`)

// redactURLCreds removes embedded credentials from any URL in s before it is
// logged, so git's diagnostic output cannot leak a clone URL's user:password.
func redactURLCreds(s string) string {
	return urlCredsRe.ReplaceAllString(s, "$1[redacted]@")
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
	// scp-style: git@github.com:org/repo.git — no scheme, a ":" after a host.
	if !strings.Contains(raw, "://") {
		if at := strings.Index(raw, "@"); at > 0 && strings.Contains(raw[at:], ":") {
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

	cmd := exec.CommandContext(ctx, "git",
		"-c", "core.hooksPath=/dev/null", // no repo-supplied hooks run
		"-c", "protocol.ext.allow=never", // block the ext:: command transport
		"-c", "protocol.file.allow=never", // block file:: / local shortcut abuse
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
		log.Printf("[codescan] git clone failed (dst=%s): %v: %s", dstDir, err, redactURLCreds(strings.TrimSpace(string(out))))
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
