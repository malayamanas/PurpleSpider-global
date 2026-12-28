// Package bench is PentestBench: a benchmark + regression harness for PurpleSpider
// (P6). It scores a task's findings against a per-fixture spec of planted
// vulnerabilities, keyed on CONFIRMED EXPLOITS (proven findings via P0 replay), not
// mere mentions. The scoring engine is pure and deterministic; the live-e2e runner
// (runner.go) drives a real task against a fixture and feeds its findings here.
package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Expected is one planted vulnerability a fixture is known to contain.
type Expected struct {
	ID        string   `json:"id"`                 // stable identifier within the spec
	VulnClass string   `json:"vulnclass"`          // canonical class, e.g. "idor", "ssrf", "sqli"
	Severity  string   `json:"severity"`           // critical|high|medium|low (informational)
	Endpoint  string   `json:"endpoint,omitempty"` // optional: where it lives (display/soft match)
	MustProve bool     `json:"must_prove"`         // if true, only a PROVEN finding counts as recalled
	Aliases   []string `json:"aliases,omitempty"`  // other vulnclass spellings that should match
	Note      string   `json:"note,omitempty"`     // what/why, for humans
}

// Spec describes one benchmark fixture: how to reach it and what it should yield.
type Spec struct {
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	Target      string     `json:"target,omitempty"`       // base URL the agent is pointed at
	Compose     string     `json:"compose,omitempty"`      // optional compose file (relative to the spec)
	ServicePort int        `json:"service_port,omitempty"` // host port the fixture listens on
	ReadyPath   string     `json:"ready_path,omitempty"`   // health path to poll before starting (default "/")
	Expected    []Expected `json:"expected"`
}

// LoadSpec reads and validates a spec JSON file.
func LoadSpec(path string) (*Spec, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Spec
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("parse spec %s: %w", path, err)
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("invalid spec %s: %w", path, err)
	}
	return &s, nil
}

// Validate checks a spec is well-formed (used by CI spec validation).
func (s *Spec) Validate() error {
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("spec name is required")
	}
	if len(s.Expected) == 0 {
		return fmt.Errorf("spec %q has no expected findings", s.Name)
	}
	seen := map[string]bool{}
	for i, e := range s.Expected {
		if strings.TrimSpace(e.VulnClass) == "" {
			return fmt.Errorf("spec %q expected[%d] has no vulnclass", s.Name, i)
		}
		id := e.ID
		if id == "" {
			id = e.VulnClass
		}
		if seen[id] {
			return fmt.Errorf("spec %q has duplicate expected id %q", s.Name, id)
		}
		seen[id] = true
	}
	return nil
}

// ActualFinding is a finding produced by a run (mapped from the server's FindingDTO)
// or supplied as JSON to the scorer.
type ActualFinding struct {
	VulnClass  string `json:"vulnclass"`
	Severity   string `json:"severity,omitempty"`
	Validation string `json:"validation,omitempty"` // unverified|validated|proven
	Summary    string `json:"summary,omitempty"`
	Kind       string `json:"kind,omitempty"` // "chain" findings are scored like any other
}

// LoadActuals reads a findings JSON file (an array of ActualFinding).
func LoadActuals(path string) ([]ActualFinding, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []ActualFinding
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("parse findings %s: %w", path, err)
	}
	return out, nil
}

// normClass canonicalises a vulnclass for matching: lowercase, drop any non-alnum.
func normClass(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// matchClasses is the normalized set a finding of this expected may be reported as.
func (e Expected) matchClasses() map[string]bool {
	m := map[string]bool{normClass(e.VulnClass): true}
	for _, a := range e.Aliases {
		if n := normClass(a); n != "" {
			m[n] = true
		}
	}
	return m
}
