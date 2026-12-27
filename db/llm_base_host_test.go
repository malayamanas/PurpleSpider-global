package db

import "testing"

// llmEndpointChanged decides whether a keyless profile update must drop its
// stored key: true when the endpoint moved (different origin, an https→http
// downgrade, or a proxy change on a non-TLS endpoint), false for same-origin
// edits (priority, path, trailing slash).
func TestLLMEndpointChanged(t *testing.T) {
	cases := []struct {
		name                           string
		oldURL, newURL, oldPrx, newPrx string
		want                           bool
	}{
		{"identical", "http://10.0.0.198:40058/v1", "http://10.0.0.198:40058/v1", "", "", false},
		{"trailing slash only", "http://h:8000/v1", "http://h:8000/v1/", "", "", false},
		{"same origin, different path", "https://h:8000/v1", "https://h:8000/v2", "", "", false},
		{"different host", "http://10.0.0.198:40058/v1", "http://10.0.0.5:40058/v1", "", "", true},
		{"different port same host", "http://h:8000/v1", "http://h:9000/v1", "", "", true},
		{"https to http downgrade, same host", "https://h/v1", "http://h/v1", "", "", true},
		{"https default vs explicit 443", "https://h/v1", "https://h:443/v1", "", "", false},
		{"cloud (empty) to custom", "", "http://10.0.0.198:40058/v1", "", "", true},
		{"custom to cloud (empty)", "http://10.0.0.198:40058/v1", "", "", "", true},
		{"both empty cloud", "", "", "", "", false},
		{"proxy change on http endpoint", "http://h:8000/v1", "http://h:8000/v1", "", "http://p:3128", true},
		{"proxy change on https endpoint ignored", "https://h/v1", "https://h/v1", "", "http://p:3128", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := llmEndpointChanged(c.oldURL, c.newURL, c.oldPrx, c.newPrx); got != c.want {
				t.Fatalf("llmEndpointChanged(%q,%q,%q,%q)=%v want %v",
					c.oldURL, c.newURL, c.oldPrx, c.newPrx, got, c.want)
			}
		})
	}
}
