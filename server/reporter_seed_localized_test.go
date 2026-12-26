package server

import (
	"testing"
	"unicode"
)

// TestReporterSeedLabelsKeptForWebMirror pins the seeded reporter agent's
// display labels (reporterAgentName / reporterAgentDescription). They are
// deliberately still the Korean seed text: web/src/lib/agent-i18n.ts
// (EDITABLE_SEEDS.reporter) translates the reporter's name/description only
// while the DB value equals this exact seed text, and existing databases hold
// it. Switching the seed to English needs the web mirror and a DB seed
// migration to change together. Until then the labels must stay non-empty and
// free of Chinese Han characters (the pre-Korean source).
func TestReporterSeedLabelsKeptForWebMirror(t *testing.T) {
	for label, msg := range map[string]string{
		"reporter_name":        reporterAgentName,
		"reporter_description": reporterAgentDescription,
	} {
		if msg == "" {
			t.Fatalf("%s: empty label", label)
		}
		for _, r := range msg {
			if unicode.Is(unicode.Han, r) {
				t.Fatalf("%s: Chinese Han characters remain: %q", label, msg)
			}
		}
	}
}
