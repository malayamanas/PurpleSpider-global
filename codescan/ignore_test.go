package codescan

import "testing"

func TestIgnoreMatcher(t *testing.T) {
	lines := []string{
		"# a comment",
		"",
		"*.log",            // any .log at any depth
		"node_modules",     // dir/file named node_modules anywhere, + contents
		"/build",           // only root build
		"secret/",          // directory-only
		"docs/**/draft.md", // anchored, spanning
		"!keep.log",        // negation (un-ignore)
	}
	m := newIgnoreMatcher(lines)

	cases := []struct {
		path  string
		isDir bool
		want  bool
	}{
		{"app.log", false, true},
		{"sub/dir/app.log", false, true},
		{"keep.log", false, false},           // negated
		{"sub/keep.log", false, false},       // negated at any depth
		{"node_modules", true, true},         // dir match
		{"node_modules/x/y.js", false, true}, // contents of ignored dir
		{"build", true, true},                // root build
		{"src/build", true, false},           // not root → not matched by /build
		{"secret", true, true},               // dir-only matches a dir
		{"secret", false, false},             // dir-only must NOT match a file
		{"secret/token.txt", false, true},    // under an ignored dir
		{"docs/a/b/draft.md", false, true},   // ** spans
		{"docs/draft.md", false, true},       // ** can be zero dirs
		{"README.md", false, false},          // nothing matches
	}
	for _, c := range cases {
		if got := m.Match(c.path, c.isDir); got != c.want {
			t.Errorf("Match(%q, isDir=%v) = %v, want %v", c.path, c.isDir, got, c.want)
		}
	}
}

// Matching is case-insensitive so a case-insensitive filesystem cannot be used to
// bypass an exclusion by requesting a different case.
func TestIgnoreCaseInsensitive(t *testing.T) {
	m := newIgnoreMatcher([]string{"secret.txt", "Vendor/"})
	if !m.Match("SECRET.TXT", false) {
		t.Error("SECRET.TXT should match secret.txt rule")
	}
	if !m.Match("vendor/lib.go", false) {
		t.Error("vendor/lib.go should match Vendor/ rule case-insensitively")
	}
}

// A case-sensitive negation must not case-fold to re-include a differently-cased
// excluded file (that would widen access, the unsafe direction).
func TestIgnoreNegationIsCaseSensitive(t *testing.T) {
	m := newIgnoreMatcher([]string{"secret*", "!SECRET.md"})
	if !m.Match("secret.md", false) {
		t.Error("secret.md must stay ignored: the !SECRET.md negation is a different case")
	}
	if m.Match("SECRET.md", false) {
		t.Error("SECRET.md should be un-ignored by its exact-case negation")
	}
}

func TestIgnoreNilAndEmpty(t *testing.T) {
	var m *ignoreMatcher
	if m.Match("anything", false) {
		t.Error("nil matcher must ignore nothing")
	}
	e := newIgnoreMatcher(nil)
	if e.Match("x.go", false) {
		t.Error("empty matcher must ignore nothing")
	}
}
