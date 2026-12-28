package bench

import (
	"path/filepath"
	"testing"
)

// Every shipped fixture spec (purpose-built and external) must load + validate, so
// a malformed spec fails CI rather than at run time.
func TestShippedSpecsValid(t *testing.T) {
	specs, err := filepath.Glob("fixtures/*/spec.json")
	if err != nil {
		t.Fatal(err)
	}
	ext, _ := filepath.Glob("fixtures/external/*/spec.json")
	specs = append(specs, ext...)
	if len(specs) == 0 {
		t.Fatal("no fixture specs found")
	}
	names := map[string]bool{}
	for _, p := range specs {
		s, err := LoadSpec(p)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		if names[s.Name] {
			t.Errorf("%s: duplicate spec name %q", p, s.Name)
		}
		names[s.Name] = true
		if s.Target == "" {
			t.Errorf("%s: spec %q has no target (needed by the runner)", p, s.Name)
		}
	}
	t.Logf("validated %d shipped specs", len(specs))
}
