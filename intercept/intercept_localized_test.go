package intercept

import (
	"fmt"
	"strings"
	"testing"
	"unicode"

	"github.com/malayamanas/PurpleSpider-global/config"
)

// hasHangul reports whether s contains any Hangul character.
func hasHangul(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Hangul, r) {
			return true
		}
	}
	return false
}

// hasHan reports whether s contains any CJK Han ideograph.
func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// assertEnglish fails if s is empty or still carries Hangul or Han characters.
// Reverting any message back to Korean or Chinese trips it, so it is not vacuous.
func assertEnglish(t *testing.T, label, s string) {
	t.Helper()
	if strings.TrimSpace(s) == "" {
		t.Errorf("%s: empty message", label)
	}
	if hasHangul(s) {
		t.Errorf("%s: Hangul left in English source text: %q", label, s)
	}
	if hasHan(s) {
		t.Errorf("%s: Han left in English source text: %q", label, s)
	}
}

// withLanguage pins config.ActiveLanguage for the duration of the test.
func withLanguage(t *testing.T, lang string) {
	t.Helper()
	prev := config.CurrentLanguage
	config.CurrentLanguage = func() string { return lang }
	t.Cleanup(func() { config.CurrentLanguage = prev })
}

// TestInterceptMessagesEnglish pins the user-facing judge/approval messages to
// English source text. These surface in the approval record reason, the activity
// stream, and the 409 response for an already-decided request.
func TestInterceptMessagesEnglish(t *testing.T) {
	for _, c := range []struct{ name, s string }{
		{"msgReviewContextIncomplete", msgReviewContextIncomplete},
		{"msgModelApprovalFailed", msgModelApprovalFailed},
		{"msgModelOutputUnparsable", msgModelOutputUnparsable},
		{"msgToolApprovalRequestFmt", msgToolApprovalRequestFmt},
		{"reasonWorkCanceled", reasonWorkCanceled},
		{"reasonWorkCanceledPreExec", reasonWorkCanceledPreExec},
		{"reasonApprovalTimeout", reasonApprovalTimeout},
		{"reasonManualDeny", reasonManualDeny},
		{"reasonManualAllow", reasonManualAllow},
		{"ErrAlreadyDecided", ErrAlreadyDecided.Error()},
	} {
		assertEnglish(t, c.name, c.s)
	}
}

// TestJudgeActionLabelLocalized checks the judge verdict labels follow the active
// language: English for en, Korean (허용 / 차단 / 확인 요청, per the glossary) for ko,
// an English fallback table, and an unknown action still
// passes through untranslated.
func TestJudgeActionLabelLocalized(t *testing.T) {
	withLanguage(t, "en")
	for _, action := range []string{"allow", "deny", "ask"} {
		got := judgeActionLabel(action)
		assertEnglish(t, "en judgeActionLabel("+action+")", got)
		if got != judgeActionLabels["en"][action] {
			t.Errorf("en judgeActionLabel(%s) = %q, want %q", action, got, judgeActionLabels["en"][action])
		}
	}

	withLanguage(t, "ko")
	wantKo := map[string]string{"allow": "허용", "deny": "차단", "ask": "확인 요청"}
	for action, want := range wantKo {
		if got := judgeActionLabel(action); got != want {
			t.Errorf("ko judgeActionLabel(%s) = %q, want %q", action, got, want)
		}
	}

	// English is the fallback table, so it must cover every action.
	for _, action := range []string{"allow", "deny", "ask"} {
		if judgeActionLabels["en"][action] == "" {
			t.Errorf("judgeActionLabels[en][%s] is missing; English is the fallback", action)
		}
	}

	if got := judgeActionLabel("weird"); got != "weird" {
		t.Errorf("judgeActionLabel(weird) = %q, want passthrough", got)
	}
}

// TestDefaultMessageEnglish checks the rule-derived deny/ask messages are English
// and still embed the rule name, while allow stays empty.
func TestDefaultMessageEnglish(t *testing.T) {
	for _, action := range []string{"deny", "ask"} {
		msg := defaultMessage(action, "R1")
		assertEnglish(t, "defaultMessage("+action+")", msg)
		if !strings.Contains(msg, "[R1]") {
			t.Errorf("defaultMessage(%s) dropped rule name: %q", action, msg)
		}
	}
	if got := defaultMessage("allow", "R1"); got != "" {
		t.Errorf("defaultMessage(allow) = %q, want empty", got)
	}
}

// TestToolApprovalSummaryFormat checks the activity summary is English and stays
// parseable by transcript.tsx, which extracts the pending id via /\(#(\d+)\)/ and
// the tool name as the second whitespace-separated word ("Tool <name> approval").
func TestToolApprovalSummaryFormat(t *testing.T) {
	s := fmt.Sprintf(msgToolApprovalRequestFmt, "Bash", 42)
	assertEnglish(t, "msgToolApprovalRequestFmt", s)
	if s != "Tool Bash approval request (#42)" {
		t.Errorf("summary = %q, want %q (transcript.tsx parses this shape)", s, "Tool Bash approval request (#42)")
	}
	if !strings.HasSuffix(s, "(#42)") {
		t.Errorf("summary lost the (#N) marker (transcript.tsx pending_id regex): %q", s)
	}
	if f := strings.Fields(s); len(f) < 3 || f[1] != "Bash" {
		t.Errorf("tool name is not the second word (transcript.tsx toolName regex): %q", s)
	}
}
