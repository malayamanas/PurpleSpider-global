package server

import (
	"testing"
	"unicode"

	"github.com/malayamanas/PurpleSpider-global/config"
)

// TestTrMsgSwitchesLanguage pins the backend output-language switching: an
// English source message is returned verbatim under en, translated under
// ko/zh/es/ja; the unwired/unknown-language fallback (DefaultLanguage = en)
// returns the English source. This is the backend analogue of the web i18n catalog.
func TestTrMsgSwitchesLanguage(t *testing.T) {
	t.Cleanup(func() { config.CurrentLanguage = nil })
	hasHangul := func(s string) bool {
		for _, r := range s {
			if unicode.Is(unicode.Hangul, r) {
				return true
			}
		}
		return false
	}
	// A representative catalog key (an existing server error constant value).
	const msg = errAssetIDRequired
	if hasHangul(msg) {
		t.Fatalf("precondition: source message should be English, got %q", msg)
	}
	// en → the source itself.
	config.CurrentLanguage = func() string { return "en" }
	if got := trMsg(msg); got != msg {
		t.Fatalf("en: trMsg must return the English source, got %q", got)
	}
	// ko → Korean.
	config.CurrentLanguage = func() string { return "ko" }
	if got := trMsg(msg); !hasHangul(got) {
		t.Fatalf("ko: trMsg must return the Korean translation, got %q", got)
	}
	// Unwired and unknown codes fall back to English: the source itself.
	for name, lang := range map[string]func() string{"unwired": nil, "unknown": func() string { return "fr" }} {
		config.CurrentLanguage = lang
		if got := trMsg(msg); got != msg {
			t.Fatalf("%s: trMsg must fall back to the English source, got %q", name, got)
		}
	}
	// zh/es/ja → a translated, non-empty string different from the source.
	for _, lang := range []string{"zh", "es", "ja"} {
		config.CurrentLanguage = func() string { return lang }
		got := trMsg(msg)
		if got == "" || got == msg {
			t.Fatalf("%s: trMsg must translate away from the English source, got %q", lang, got)
		}
	}

	// A string not in the catalog (propagated lower-layer error) passes through.
	config.CurrentLanguage = func() string { return "en" }
	const notInCatalog = "some-lower-layer-error: connection refused"
	if got := trMsg(notInCatalog); got != notInCatalog {
		t.Fatalf("non-catalog string must pass through unchanged, got %q", got)
	}
}
