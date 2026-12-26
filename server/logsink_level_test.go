package server

import "testing"

// Log lines are English now, but older packages and stored lines may still be
// Chinese: both must map to the same level.
func TestLevelOfClassifiesEnglishAndChineseKeywords(t *testing.T) {
	for msg, want := range map[string]string{
		"[tools] refresh x schema failed: boom":                  "error",
		"[activity] task 4 dropped activity record":              "error",
		"[auth] request rejected":                                "error",
		"[mcp] server unreachable":                               "error",
		"[tools] 刷新失败":                                           "error",
		"[worker work#1] task 4 intent #13 retrying in 3s (1/2)": "warn",
		"[worker] 3 秒后重试":                                        "warn",
		"[notify] background notification loop disabled":         "warn",
		"[auth] wrote new JWT key to /app/keys/jwt.key":          "info",
	} {
		if got := levelOf(msg); got != want {
			t.Errorf("levelOf(%q) = %q, want %q", msg, got, want)
		}
	}
}
