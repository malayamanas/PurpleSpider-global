package db

import "testing"

// llmBaseHostChanged decides whether a keyless profile update must drop its
// stored key: true when the endpoint host moved (so a stale key can't ride to a
// new host), false for same-host edits (priority, path, trailing slash).
func TestLLMBaseHostChanged(t *testing.T) {
	cases := []struct {
		name, old, new string
		want           bool
	}{
		{"identical", "http://10.0.0.198:40058/v1", "http://10.0.0.198:40058/v1", false},
		{"trailing slash only", "http://h:8000/v1", "http://h:8000/v1/", false},
		{"same host, different path", "http://h:8000/v1", "http://h:8000/v2", false},
		{"different host", "http://10.0.0.198:40058/v1", "http://10.0.0.5:40058/v1", true},
		{"different port same host", "http://h:8000/v1", "http://h:9000/v1", true},
		{"cloud (empty) to custom", "", "http://10.0.0.198:40058/v1", true},
		{"custom to cloud (empty)", "http://10.0.0.198:40058/v1", "", true},
		{"both empty cloud", "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := llmBaseHostChanged(c.old, c.new); got != c.want {
				t.Fatalf("llmBaseHostChanged(%q,%q)=%v want %v", c.old, c.new, got, c.want)
			}
		})
	}
}
