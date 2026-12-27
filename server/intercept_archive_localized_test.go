package server

import (
	"net/url"
	"testing"
	"unicode"

	"github.com/malayamanas/PurpleSpider-global/config"
)

// assertEnglishMessage fails when msg is empty or still carries Hangul or a CJK
// Han ideograph. English is the source language of backend messages, so any
// Hangul/Han left in a source constant or an unwired (English) response marks an
// untranslated string.
func assertEnglishMessage(t *testing.T, label, msg string) {
	t.Helper()
	if msg == "" {
		t.Fatalf("%s: empty message", label)
	}
	for _, r := range msg {
		if unicode.Is(unicode.Han, r) {
			t.Fatalf("%s: Chinese Han characters remain: %q", label, msg)
		}
		if unicode.Is(unicode.Hangul, r) {
			t.Fatalf("%s: Korean Hangul remains: %q", label, msg)
		}
	}
}

// containsHangul reports whether s carries at least one Hangul character.
func containsHangul(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Hangul, r) {
			return true
		}
	}
	return false
}

// withLanguage switches the active output language for the rest of the test and
// restores the previous hook on cleanup.
func withLanguage(t *testing.T, lang string) {
	t.Helper()
	prev := config.CurrentLanguage
	config.CurrentLanguage = func() string { return lang }
	t.Cleanup(func() { config.CurrentLanguage = prev })
}

// assertKoTranslation fails unless the English source message has a Korean
// catalog translation: trMsg under "ko" must differ from the source and carry
// Hangul, with no Han ideographs. It switches the language only for its own
// lookup.
func assertKoTranslation(t *testing.T, label, en string) {
	t.Helper()
	prev := config.CurrentLanguage
	config.CurrentLanguage = func() string { return "ko" }
	ko := trMsg(en)
	config.CurrentLanguage = prev
	if ko == en {
		t.Fatalf("%s: no ko catalog translation for %q", label, en)
	}
	for _, r := range ko {
		if unicode.Is(unicode.Han, r) {
			t.Fatalf("%s: ko translation carries Han characters: %q", label, ko)
		}
	}
	if !containsHangul(ko) {
		t.Fatalf("%s: ko translation has no Hangul: %q", label, ko)
	}
}

// TestInterceptArchiveErrorsLocalized guards the F3 first bundle: every
// user-facing error response produced by the pure validators in intercept.go and
// task_archives.go must be English at source (no Hangul, no Han); the ones that
// reach writeErr verbatim must also keep their Korean catalog translation.
func TestInterceptArchiveErrorsLocalized(t *testing.T) {
	// intercept.go: interceptFilterParams — query-string validation.
	if _, err := interceptFilterParams(url.Values{"status": {"bogus"}}); err == nil {
		t.Fatal("status validation must not pass")
	} else {
		assertEnglishMessage(t, "filter.status", err.Error())
		assertKoTranslation(t, "filter.status", err.Error())
	}
	if _, err := interceptFilterParams(url.Values{"decision_source": {"bogus"}}); err == nil {
		t.Fatal("decision_source validation must not pass")
	} else {
		assertEnglishMessage(t, "filter.decision_source", err.Error())
		assertKoTranslation(t, "filter.decision_source", err.Error())
	}

	// intercept.go: validateInterceptRuleReq — each branch isolated by making the
	// earlier fields valid.
	ruleCases := []struct {
		label string
		req   interceptRuleReq
	}{
		{"rule.name", interceptRuleReq{Name: ""}},
		{"rule.match_target", interceptRuleReq{Name: "r", MatchTarget: "bad"}},
		{"rule.match_type", interceptRuleReq{Name: "r", MatchTarget: "tool_name", MatchType: "bad"}},
		{"rule.pattern_empty", interceptRuleReq{Name: "r", MatchTarget: "tool_name", MatchType: "string", Pattern: ""}},
		{"rule.action", interceptRuleReq{Name: "r", MatchTarget: "tool_name", MatchType: "string", Pattern: "p", Action: "bad"}},
		{"rule.regex", interceptRuleReq{Name: "r", MatchTarget: "tool_name", MatchType: "regex", Pattern: "(", Action: "allow"}},
	}
	for _, tc := range ruleCases {
		err := validateInterceptRuleReq(tc.req)
		if err == nil {
			t.Fatalf("%s: validation must not pass", tc.label)
		}
		assertEnglishMessage(t, tc.label, err.Error())
		if tc.label != "rule.regex" { // the regex error wraps the parser's error text
			assertKoTranslation(t, tc.label, err.Error())
		}
	}

	// task_archives.go: normalizeArchiveIDs — batch id validation.
	if _, err := normalizeArchiveIDs(nil); err == nil {
		t.Fatal("empty archive_ids validation must not pass")
	} else {
		assertEnglishMessage(t, "archive_ids.empty", err.Error())
		assertKoTranslation(t, "archive_ids.empty", err.Error())
	}
	tooMany := make([]int64, 101)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	if _, err := normalizeArchiveIDs(tooMany); err == nil {
		t.Fatal("validation of 101 archive_ids must not pass")
	} else {
		assertEnglishMessage(t, "archive_ids.too_many", err.Error())
		assertKoTranslation(t, "archive_ids.too_many", err.Error())
	}
	if _, err := normalizeArchiveIDs([]int64{0}); err == nil {
		t.Fatal("validation of archive id 0 must not pass")
	} else {
		assertEnglishMessage(t, "archive_ids.nonpositive", err.Error())
	}

	// task_archives.go: validateArchivePath — package path validation.
	if err := validateArchivePath("/tmp/PurpleSpider-data", ""); err == nil {
		t.Fatal("empty archive path validation must not pass")
	} else {
		assertEnglishMessage(t, "archive_path.empty", err.Error())
	}
	if err := validateArchivePath("/tmp/PurpleSpider-data", "/etc/passwd"); err == nil {
		t.Fatal("validation of a path outside the managed directory must not pass")
	} else {
		assertEnglishMessage(t, "archive_path.outside", err.Error())
	}
}
