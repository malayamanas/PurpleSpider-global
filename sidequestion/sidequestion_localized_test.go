package sidequestion

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode"
)

// assertEnglish fails if msg is empty or carries Hangul or CJK Han characters
// (= leftover untranslated Korean or Chinese). ASCII field names are fine.
func assertEnglish(t *testing.T, label, msg string) {
	t.Helper()
	if strings.TrimSpace(msg) == "" {
		t.Fatalf("%s: empty message", label)
	}
	for _, r := range msg {
		if unicode.Is(unicode.Han, r) {
			t.Fatalf("%s: Han left in English source text: %q", label, msg)
		}
		if unicode.Is(unicode.Hangul, r) {
			t.Fatalf("%s: Hangul left in English source text: %q", label, msg)
		}
	}
}

// TestSideQuestionOutputsEnglish guards F21: every user-facing side-question error
// and answer-text literal produced by this package must be English source text.
// These surface through /api/.../side-questions into the chat side-question panel,
// so a revert to Korean or Chinese here is a user-visible regression.
func TestSideQuestionOutputsEnglish(t *testing.T) {
	assertEnglish(t, "ErrContextBudget", ErrContextBudget.Error())
	assertEnglish(t, "errSideModelInterrupted", errSideModelInterrupted.Error())
	assertEnglish(t, "errSideNoAnswer", errSideNoAnswer.Error())
	assertEnglish(t, "msgSideToolUnavailable", msgSideToolUnavailable)
	assertEnglish(t, "errSideSummaryCallCap", errSideSummaryCallCap.Error())
	assertEnglish(t, "sideSummaryFailedPrefix", sideSummaryFailedPrefix)
	assertEnglish(t, "errSideSummaryIncomplete", errSideSummaryIncomplete.Error())
	assertEnglish(t, "errSideSummaryOverBudget", errSideSummaryOverBudget.Error())
	assertEnglish(t, "errSideHistoryCursor", errSideHistoryCursor.Error())
	assertEnglish(t, "errSideCompactionStalled", errSideCompactionStalled.Error())
}

// TestSideQuestionBudgetSentinelPreserved: localizing the message must not break
// callers that branch on the ErrContextBudget sentinel with errors.Is (see
// context_test.go, which relies on it after the recovery path gives up).
func TestSideQuestionBudgetSentinelPreserved(t *testing.T) {
	if !errors.Is(fmt.Errorf("prepare: %w", ErrContextBudget), ErrContextBudget) {
		t.Fatal("ErrContextBudget sentinel identity (errors.Is) is broken")
	}
}

// TestSideQuestionBrainEnglish: the agent-brain prompts (the answering
// instruction and the summary instruction) were translated from Chinese to
// English by owner decision; pin that so a partial revert to Chinese is caught.
func TestSideQuestionBrainEnglish(t *testing.T) {
	for _, c := range []struct{ label, text string }{
		{"instruction", instruction},
		{"summaryInstruction", summaryInstruction},
	} {
		if strings.TrimSpace(c.text) == "" {
			t.Errorf("%s: brain prompt is empty", c.label)
		}
		for _, r := range c.text {
			if unicode.Is(unicode.Han, r) {
				t.Errorf("%s: brain prompt still contains Chinese text", c.label)
				break
			}
		}
	}
}
