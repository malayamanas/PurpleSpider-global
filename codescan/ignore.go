package codescan

import (
	"path/filepath"
	"regexp"
	"strings"
)

// ignoreMatcher applies a common subset of .gitignore / .purplespiderignore
// semantics to repo-relative, slash-separated paths. It is deliberately not a
// full gitignore implementation: it supports comments, blank lines, "!" negation,
// a trailing "/" (directory-only), a leading "/" or an embedded "/" (anchored to
// the repo root, otherwise matched at any depth), and the "*", "**" and "?" globs.
// The last matching rule wins, as in gitignore.
type ignoreMatcher struct {
	rules []ignoreRule
}

type ignoreRule struct {
	re      *regexp.Regexp // matches the name itself and everything under it
	selfRe  *regexp.Regexp // matches only the name itself (no trailing path)
	negate  bool
	dirOnly bool
}

// newIgnoreMatcher compiles the given pattern lines (from one or more ignore
// files, concatenated in order). Invalid patterns are skipped, never fatal.
func newIgnoreMatcher(lines []string) *ignoreMatcher {
	m := &ignoreMatcher{}
	for _, raw := range lines {
		if r, ok := compileIgnore(raw); ok {
			m.rules = append(m.rules, r)
		}
	}
	return m
}

// Match reports whether rel (a clean, slash-separated path relative to the repo
// root, never with a leading slash) is ignored.
func (m *ignoreMatcher) Match(rel string, isDir bool) bool {
	if m == nil {
		return false
	}
	rel = strings.TrimPrefix(rel, "/")
	ignored := false
	for _, r := range m.rules {
		if !r.re.MatchString(rel) {
			continue
		}
		// A directory-only rule still ignores the directory's *contents* (which are
		// real files), but must not ignore a plain file that merely shares the name.
		if r.dirOnly && !isDir && r.selfRe.MatchString(rel) {
			continue
		}
		ignored = !r.negate
	}
	return ignored
}

// ignoredPath reports whether rel is ignored, accounting for ancestors: if any
// parent directory is ignored, the entry is ignored and a leaf-level "!" negation
// cannot rescue it (matching git's rule that you cannot re-include a file under an
// excluded directory). The tree walk prunes ignored directories for itself; this
// is for direct path lookups like ReadFile.
func (m *ignoreMatcher) ignoredPath(rel string, isDir bool) bool {
	if m == nil {
		return false
	}
	rel = strings.Trim(filepath.ToSlash(rel), "/")
	if rel == "" || rel == "." {
		return false
	}
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		if m.Match(strings.Join(parts[:i], "/"), true) {
			return true
		}
	}
	return m.Match(rel, isDir)
}

func compileIgnore(raw string) (ignoreRule, bool) {
	line := strings.TrimRight(raw, " \t\r\n")
	line = strings.TrimLeft(line, " \t")
	if line == "" || strings.HasPrefix(line, "#") {
		return ignoreRule{}, false
	}
	var rule ignoreRule
	if strings.HasPrefix(line, "!") {
		rule.negate = true
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		rule.dirOnly = true
		line = strings.TrimSuffix(line, "/")
	}
	if line == "" {
		return ignoreRule{}, false
	}
	// Anchored when it starts with "/" or contains a "/" other than a trailing one.
	anchored := strings.HasPrefix(line, "/") || strings.Contains(line, "/")
	line = strings.TrimPrefix(line, "/")

	var body strings.Builder
	body.WriteString("^")
	if !anchored {
		// Match at any depth: an optional run of leading directories.
		body.WriteString("(?:.*/)?")
	}
	body.WriteString(globToRegex(line))

	// re also covers everything beneath a matched directory; selfRe is the bare
	// name only, so Match can tell "the dir itself" from "something under it".
	// Exclusion rules match case-insensitively: on a case-insensitive filesystem
	// (macOS, Windows) a case-sensitive rule would otherwise be bypassed by asking
	// for a different case of an ignored name (SECRET.TXT vs secret.txt). Ignoring
	// a bit too much is the safe failure. NEGATION rules stay case-sensitive, so a
	// "!Name" re-inclusion cannot case-fold to un-ignore a different-cased excluded
	// file (which would WIDEN access — the unsafe direction).
	//
	// Known limitation: this ASCII case-fold does not cover Unicode normalization
	// (NFC/NFD) or full case folding, so an exotic-Unicode filename could still
	// slip a rule. The ignore matcher is a defense-in-depth exclusion layer, not
	// the confinement boundary (that is resolve(): resolved==abs, .git refusal,
	// symlink refusal), which does not depend on it. Use .purplespiderignore with
	// the on-disk spelling for such names.
	prefix := "(?i)"
	if rule.negate {
		prefix = ""
	}
	bodyStr := prefix + body.String()
	re, err := regexp.Compile(bodyStr + "(?:/.*)?$")
	if err != nil {
		return ignoreRule{}, false
	}
	selfRe, err := regexp.Compile(bodyStr + "$")
	if err != nil {
		return ignoreRule{}, false
	}
	rule.re = re
	rule.selfRe = selfRe
	return rule, true
}

// globToRegex translates one gitignore glob body (no leading/trailing slash
// handling — the caller does that) into a regular-expression fragment.
func globToRegex(glob string) string {
	var b strings.Builder
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch c {
		case '*':
			if i+1 < len(glob) && glob[i+1] == '*' {
				// "**" spans path separators.
				i++
				if i+1 < len(glob) && glob[i+1] == '/' {
					i++
					b.WriteString("(?:.*/)?")
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '.', '+', '(', ')', '|', '^', '$', '{', '}', '[', ']', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
