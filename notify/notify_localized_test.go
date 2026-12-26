package notify

import (
	"strings"
	"testing"
)

// hasHan 은 문자열에 CJK 통합 한자가 하나라도 있으면 true 를 반환한다.
// 번역한 라벨이 중국어로 되돌아가면(회귀) 이 판정이 잡아낸다.
func hasHan(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

// hasHangul 은 문자열에 한글 음절이 하나라도 있으면 true 를 반환한다.
func hasHangul(s string) bool {
	for _, r := range s {
		if r >= 0xAC00 && r <= 0xD7A3 {
			return true
		}
	}
	return false
}

// assertEnglish asserts that a rendered skeleton string / error contains neither
// Hangul nor Han characters: the source language of notify output is English, so
// any CJK text in it means an untranslated (or regressed) literal.
func assertEnglish(t *testing.T, where, got string) {
	t.Helper()
	if hasHan(got) {
		t.Errorf("%s: Han characters remain: %q", where, got)
	}
	if hasHangul(got) {
		t.Errorf("%s: Hangul remains (expected English): %q", where, got)
	}
}

// withLang wires notify.Lang to a fixed language for the duration of the test.
func withLang(t *testing.T, lang string) {
	t.Helper()
	prev := Lang
	Lang = func() string { return lang }
	t.Cleanup(func() { Lang = prev })
}

// TestSeverityLabelLocalized checks that every severity enum renders an English
// label by default (Lang unwired), the Korean label when Lang is "ko", and English
// for an unknown language. The labels are shared by every channel, so a regression
// here mixes languages in every message.
func TestSeverityLabelLocalized(t *testing.T) {
	wantEN := map[string]string{
		"critical": "Critical",
		"high":     "High",
		"medium":   "Medium",
		"low":      "Low",
	}
	for sev, label := range wantEN {
		got := SeverityLabel(sev)
		assertEnglish(t, "SeverityLabel("+sev+")", got)
		if !strings.Contains(got, label) {
			t.Errorf("SeverityLabel(%q)=%q, should contain %q", sev, got, label)
		}
	}
	// Unknown severities are echoed as-is (no invented values).
	if got := SeverityLabel("made_up"); got != "made_up" {
		t.Errorf("unknown severity should be kept as-is, got %q", got)
	}

	t.Run("ko", func(t *testing.T) {
		withLang(t, "ko")
		wantKO := map[string]string{
			"critical": "심각",
			"high":     "높음",
			"medium":   "중간",
			"low":      "낮음",
		}
		for sev, label := range wantKO {
			got := SeverityLabel(sev)
			if hasHan(got) || !strings.Contains(got, label) {
				t.Errorf("ko SeverityLabel(%q)=%q, should contain %q", sev, got, label)
			}
		}
	})

	t.Run("unknown language falls back to English", func(t *testing.T) {
		withLang(t, "xx")
		if got := SeverityLabel("high"); got != "🟠 High" {
			t.Errorf("unknown language should fall back to English, got %q", got)
		}
	})
}

// TestStatusLabelLocalized checks all nine disposition statuses: English by default,
// Korean when Lang is "ko" (matching the UI status.finding namespace).
func TestStatusLabelLocalized(t *testing.T) {
	wantEN := map[string]string{
		"pending":        "Pending",
		"in_progress":    "In progress",
		"confirmed":      "Confirmed",
		"resolved":       "Resolved",
		"fixed":          "Fixed",
		"false_positive": "False positive",
		"ignored":        "Ignored",
		"duplicate":      "Duplicate",
		"risk_accepted":  "Risk accepted",
	}
	for status, label := range wantEN {
		got := StatusLabel(status)
		assertEnglish(t, "StatusLabel("+status+")", got)
		if got != label {
			t.Errorf("StatusLabel(%q)=%q, expected %q", status, got, label)
		}
	}
	// Unknown statuses are echoed as-is (no invented labels).
	if got := StatusLabel("weird_status"); got != "weird_status" {
		t.Errorf("unknown status should be kept as-is, got %q", got)
	}

	t.Run("ko", func(t *testing.T) {
		withLang(t, "ko")
		wantKO := map[string]string{
			"pending":        "처리 대기",
			"in_progress":    "처리 중",
			"confirmed":      "확인됨",
			"resolved":       "처리됨",
			"fixed":          "수정됨",
			"false_positive": "오탐",
			"ignored":        "무시",
			"duplicate":      "중복",
			"risk_accepted":  "위험 수용",
		}
		for status, label := range wantKO {
			if got := StatusLabel(status); got != label {
				t.Errorf("ko StatusLabel(%q)=%q, expected %q", status, got, label)
			}
		}
	})
}

// TestItemTitlePlaceholderLocalized checks that an item with neither name nor class
// gets an English placeholder title; an empty title is never emitted.
func TestItemTitlePlaceholderLocalized(t *testing.T) {
	got := Item{}.Title()
	assertEnglish(t, "Item{}.Title()", got)
	if got == "" {
		t.Error("placeholder title must not be empty")
	}
	// Name wins when present; class is the fallback (fallback logic must not regress).
	// Korean input is intentional: names come from user/target data in any language.
	if n := (Item{Name: "로그인 SQLi"}).Title(); n != "로그인 SQLi" {
		t.Errorf("name-first logic is broken, got %q", n)
	}
	if v := (Item{VulnClass: "XSS"}).Title(); v != "XSS" {
		t.Errorf("class fallback logic is broken, got %q", v)
	}
}

// TestAssetLineLocalized checks the asset list separator and the total-count
// annotation are English/ASCII.
func TestAssetLineLocalized(t *testing.T) {
	// At or below the limit: list everything, ASCII comma separator.
	if got := assetLine([]string{"a.example.com", "b.example.com"}, 3); got != "a.example.com, b.example.com" {
		t.Errorf("separator should be an ASCII comma, got %q", got)
	}
	// Above the limit: first `limit` entries + total count (N is the full count).
	got := assetLine([]string{"a", "b", "c", "d", "e"}, 2)
	assertEnglish(t, "assetLine", got)
	if !strings.HasPrefix(got, "a, b ") || !strings.Contains(got, "(5 total)") {
		t.Errorf("should list a, b and annotate the total as '(5 total)', got %q", got)
	}
}
