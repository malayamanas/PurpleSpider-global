package selfupdate

// Regression tests (F20) pinning that the self-update path's user-facing
// progress and error texts are English. update.go's updateHub forwards Stage's
// progress callback messages as SSE progress.message, and the errors returned by
// Stage/FetchLatest/Rollback as progress.error / writeErr bodies / boot_notice,
// verbatim to the frontend (update-card). There is no translation layer for
// them, so they must be English: no Hangul and no Han characters.

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func hasHangul(s string) bool {
	for _, r := range s {
		if r >= 0xAC00 && r <= 0xD7A3 {
			return true
		}
	}
	return false
}

func hasHanzi(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

// assertEnglishError asserts that err is non-nil, non-empty, and contains no
// Hangul or Han characters.
func assertEnglishError(t *testing.T, label string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected an error, got nil", label)
	}
	assertEnglishText(t, label, err.Error())
}

// assertEnglishText asserts that msg is non-empty and contains no Hangul or Han characters.
func assertEnglishText(t *testing.T, label, msg string) {
	t.Helper()
	if strings.TrimSpace(msg) == "" {
		t.Errorf("%s: empty message", label)
	}
	if hasHangul(msg) {
		t.Errorf("%s: still contains Korean characters: %q", label, msg)
	}
	if hasHanzi(msg) {
		t.Errorf("%s: still contains Chinese characters: %q", label, msg)
	}
}

// rtFunc injects fake responses into an http.Client; GitHub is never contacted.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func stubClient(status int, body string) *http.Client {
	return &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	})}
}

// TestCheckURLErrorsEnglish: TestCheckURLRejectsNonGitHub only checks that the URL is
// rejected; this checks that both rejection paths produce English errors.
func TestCheckURLErrorsEnglish(t *testing.T) {
	nonHTTPS := checkURL(mustParse(t, "http://api.github.com/x"))
	assertEnglishError(t, "non-https", nonHTTPS)
	if !strings.Contains(nonHTTPS.Error(), "HTTPS") {
		t.Errorf("non-https error does not mention HTTPS: %q", nonHTTPS.Error())
	}

	nonGitHub := checkURL(mustParse(t, "https://evil.example.com/x"))
	assertEnglishError(t, "non-github-host", nonGitHub)
	if !strings.Contains(nonGitHub.Error(), "GitHub") {
		t.Errorf("non-github error does not mention GitHub: %q", nonGitHub.Error())
	}
}

// TestFetchLatestErrorsEnglish: the version-check path's errors (rate limit, no
// release, other status, parse failure, missing tag) are English. A fake
// transport keeps the test off the network.
func TestFetchLatestErrorsEnglish(t *testing.T) {
	ctx := context.Background()

	_, errRate := FetchLatest(ctx, stubClient(http.StatusForbidden, ""))
	assertEnglishError(t, "rate-limited", errRate)
	if !strings.Contains(errRate.Error(), "60") {
		t.Errorf("rate-limit error does not mention 60: %q", errRate.Error())
	}

	_, errNF := FetchLatest(ctx, stubClient(http.StatusNotFound, ""))
	assertEnglishError(t, "not-found", errNF)

	_, errStatus := FetchLatest(ctx, stubClient(http.StatusInternalServerError, ""))
	assertEnglishError(t, "bad-status", errStatus)
	if !strings.Contains(errStatus.Error(), "GitHub") {
		t.Errorf("status error does not mention GitHub: %q", errStatus.Error())
	}

	_, errJSON := FetchLatest(ctx, stubClient(http.StatusOK, "{not json"))
	assertEnglishError(t, "bad-json", errJSON)

	_, errTag := FetchLatest(ctx, stubClient(http.StatusOK, "{}"))
	assertEnglishError(t, "missing-tag", errTag)
	if !strings.Contains(errTag.Error(), "tag") {
		t.Errorf("missing-tag error does not mention tag: %q", errTag.Error())
	}
}

// TestStageMissingAssetEnglish: when the release has no package for the current
// platform, Stage stops with an English error before downloading (FindAsset fails,
// no network access). Depending on the environment checkWritable may stop it first;
// that error is English too, so only the language is asserted.
func TestStageMissingAssetEnglish(t *testing.T) {
	rel := &Release{TagName: "v9.9.9"} // no Assets
	err := Stage(context.Background(), &http.Client{}, rel, "0.0.1", nil)
	assertEnglishError(t, "stage-missing-asset", err)
}
