package db

import (
	"strings"
	"testing"
	"unicode"
)

// assertEnglishSource asserts that a user-facing constant is non-empty English
// source text: no Hangul and no Han. Reverting it to Korean or Chinese fails.
func assertEnglishSource(t *testing.T, name, s string) {
	t.Helper()
	if strings.TrimSpace(s) == "" {
		t.Fatalf("%s: empty string", name)
	}
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			t.Fatalf("%s: Han left in English source text: %q", name, s)
		}
		if unicode.Is(unicode.Hangul, r) {
			t.Fatalf("%s: Hangul left in English source text: %q", name, s)
		}
	}
}

// TestFindingRetestReasonsEnglish asserts the two terminal reasons stored in the
// finding_retests.error column and shown as item.error in the retest panel
// (finding-retest-panel) are English. They are spliced into SQL literals in
// FinishFindingRetest / RecoverFindingRetests, so they must also stay free of
// single quotes.
func TestFindingRetestReasonsEnglish(t *testing.T) {
	for name, s := range map[string]string{
		"retestNoConclusionReason":   retestNoConclusionReason,
		"retestServiceRestartReason": retestServiceRestartReason,
	} {
		assertEnglishSource(t, name, s)
		if strings.Contains(s, "'") {
			t.Fatalf("%s: contains a single quote, which breaks the SQL literal: %q", name, s)
		}
	}
}
