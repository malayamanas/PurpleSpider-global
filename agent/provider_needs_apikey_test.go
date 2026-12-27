package agent

import "testing"

// TestConfigNeedsAPIKey documents the rule: a key is required only for a cloud
// endpoint (no custom BaseURL). An open self-hosted endpoint reached via an
// explicit BaseURL (local vLLM / Ollama) is usable with no key.
func TestConfigNeedsAPIKey(t *testing.T) {
	cases := []struct {
		name    string
		apiKey  string
		baseURL string
		want    bool
	}{
		{"cloud, no key -> needs key", "", "", true},
		{"cloud, with key -> ok", "sk-123", "", false},
		{"self-hosted, no key -> ok", "", "http://10.0.0.198:40058/v1", false},
		{"self-hosted, with key -> ok", "sk-123", "http://host/v1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := Config{APIKey: c.apiKey, BaseURL: c.baseURL}
			if got := cfg.NeedsAPIKey(); got != c.want {
				t.Fatalf("NeedsAPIKey(apiKey=%q, baseURL=%q) = %v, want %v",
					c.apiKey, c.baseURL, got, c.want)
			}
		})
	}
}
