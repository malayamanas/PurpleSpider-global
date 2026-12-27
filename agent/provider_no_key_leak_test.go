package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// A keyless profile that targets an open self-hosted endpoint (custom BaseURL)
// must never leak the backend's real cloud credentials. The norma SDK falls
// back to OPENAI_API_KEY / ANTHROPIC_API_KEY from the environment when the key
// is empty; providerAPIKey() substitutes a placeholder to stop that. This drives
// a real request through the provider and asserts the server never sees the env
// secret in any credential header.
func TestKeylessCustomEndpointDoesNotLeakEnvKey(t *testing.T) {
	const envSecret = "SECRET-ENV-KEY-should-never-be-sent"
	t.Setenv("ANTHROPIC_API_KEY", envSecret)
	t.Setenv("OPENAI_API_KEY", envSecret)

	// Minimal anthropic SSE so Stream completes without error; the assertion is
	// on the request headers the server received, not the response.
	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"m","usage":{"input_tokens":1,"output_tokens":1}}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")

	var sawAuth, sawAPIKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		sawAPIKey = r.Header.Get("x-api-key")
		w.Header().Set("content-type", "text/event-stream")
		_, _ = io.WriteString(w, sse)
	}))
	defer srv.Close()

	cfg := Config{
		Format:  llm.FormatAnthropic,
		BaseURL: srv.URL, // custom endpoint
		APIKey:  "",      // open: no key configured
		Model:   "local-model",
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	req := llm.CompletionRequest{
		Messages:  []llm.Message{{Role: "user", Content: []llm.ContentBlock{{Type: "text", Text: "hi"}}}},
		MaxTokens: 16,
	}
	for _, err := range prov.Stream(context.Background(), req) {
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
	}

	if strings.Contains(sawAuth, envSecret) || strings.Contains(sawAPIKey, envSecret) {
		t.Fatalf("env secret leaked to custom endpoint: Authorization=%q x-api-key=%q", sawAuth, sawAPIKey)
	}
	if sawAPIKey != noAPIKeyPlaceholder {
		t.Fatalf("x-api-key=%q, want placeholder %q", sawAPIKey, noAPIKeyPlaceholder)
	}
}

// providerAPIKey resolves the credential by the same rule NeedsAPIKey gates on.
func TestProviderAPIKey(t *testing.T) {
	cases := []struct {
		name, apiKey, baseURL, want string
	}{
		{"cloud with key", "sk-real", "", "sk-real"},
		{"cloud no key keeps SDK env resolution", "", "", ""},
		{"custom endpoint no key -> placeholder", "", "http://h/v1", noAPIKeyPlaceholder},
		{"custom endpoint with key keeps it", "sk-real", "http://h/v1", "sk-real"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Config{APIKey: c.apiKey, BaseURL: c.baseURL}.providerAPIKey()
			if got != c.want {
				t.Fatalf("providerAPIKey(key=%q,url=%q)=%q want %q", c.apiKey, c.baseURL, got, c.want)
			}
		})
	}
}
