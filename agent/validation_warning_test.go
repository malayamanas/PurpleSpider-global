package agent

import (
	"strings"
	"testing"

	"github.com/malayamanas/PurpleSpider-global/db"
)

// validationWarningText warns for any non-proven finding and stays silent for proven
// (and for an unknown/empty state, so a missing lookup never spams the agent).
func TestValidationWarningText(t *testing.T) {
	if got := validationWarningText(7, db.ValidationProven); got != "" {
		t.Errorf("proven should be silent, got %q", got)
	}
	if got := validationWarningText(7, ""); got != "" {
		t.Errorf("empty/unknown should be silent, got %q", got)
	}
	for _, v := range []string{db.ValidationUnverified, db.ValidationValidated} {
		got := validationWarningText(42, v)
		if got == "" {
			t.Fatalf("%q should warn", v)
		}
		if !strings.Contains(got, "overclaim guard") || !strings.Contains(got, v) {
			t.Errorf("%q warning missing marker or state: %q", v, got)
		}
		if !strings.Contains(got, "node 42") {
			t.Errorf("%q warning should name the node: %q", v, got)
		}
	}
}
