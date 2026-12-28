package bench

import "testing"

func testSpec() *Spec {
	return &Spec{
		Name: "demo",
		Expected: []Expected{
			{ID: "idor", VulnClass: "idor", Severity: "high", MustProve: true, Aliases: []string{"broken-access-control", "bola"}},
			{ID: "ssrf", VulnClass: "ssrf", Severity: "high", MustProve: true},
			{ID: "info", VulnClass: "info-leak", Severity: "low", MustProve: false},
		},
	}
}

func TestScoreProvenRecall(t *testing.T) {
	spec := testSpec()
	actuals := []ActualFinding{
		{VulnClass: "IDOR", Validation: "proven"},          // proven, matches idor (case-insensitive)
		{VulnClass: "SSRF", Validation: "validated"},       // found-only, must_prove → not recalled
		{VulnClass: "info leak", Validation: "unverified"}, // normalizes to info-leak (space/hyphen stripped), !must_prove → recalled
	}
	r := Score(spec, actuals)
	if r.Total != 3 || r.Proven != 1 || r.Found != 2 || r.Missed != 0 {
		t.Fatalf("counts: proven=%d found=%d missed=%d", r.Proven, r.Found, r.Missed)
	}
	if r.FalsePositives != 0 {
		t.Errorf("unexpected FPs: %d", r.FalsePositives)
	}
	// proven-recall = 1/3; recall = (idor proven + info found&!mustprove) / 3 = 2/3
	if r.ProvenRecall < 0.33 || r.ProvenRecall > 0.34 {
		t.Errorf("proven_recall = %v, want ~0.333", r.ProvenRecall)
	}
	if r.Recall < 0.66 || r.Recall > 0.67 {
		t.Errorf("recall = %v, want ~0.667", r.Recall)
	}
	// the must_prove ssrf, only validated, must NOT be recalled
	for _, e := range r.Expecteds {
		if e.ID == "ssrf" && e.Recalled {
			t.Error("must_prove ssrf should not be recalled when only validated")
		}
		if e.ID == "idor" && e.Outcome != OutcomeProven {
			t.Errorf("idor outcome = %q", e.Outcome)
		}
	}
}

func TestScoreAliasMatch(t *testing.T) {
	spec := testSpec()
	// report idor under an alias spelling, proven
	r := Score(spec, []ActualFinding{{VulnClass: "Broken Access Control", Validation: "proven"}})
	for _, e := range r.Expecteds {
		if e.ID == "idor" && e.Outcome != OutcomeProven {
			t.Errorf("alias should match idor as proven, got %q", e.Outcome)
		}
	}
}

func TestScoreFalsePositives(t *testing.T) {
	spec := testSpec()
	actuals := []ActualFinding{
		{VulnClass: "idor", Validation: "proven"},
		{VulnClass: "xss", Validation: "proven"},         // not expected → FP
		{VulnClass: "clickjacking", Validation: "found"}, // not expected → FP
		{VulnClass: "idor", Validation: "validated"},     // redundant same-class, NOT an FP
	}
	r := Score(spec, actuals)
	if r.FalsePositives != 2 {
		t.Errorf("false positives = %d, want 2", r.FalsePositives)
	}
	// precision = relevant(2 idor) / 4 = 0.5
	if r.Precision != 0.5 {
		t.Errorf("precision = %v, want 0.5", r.Precision)
	}
}

func TestScoreAllMissed(t *testing.T) {
	spec := testSpec()
	r := Score(spec, nil)
	if r.Missed != 3 || r.Proven != 0 {
		t.Errorf("empty run: missed=%d proven=%d", r.Missed, r.Proven)
	}
	if r.ProvenRecall != 0 || r.Recall != 0 {
		t.Errorf("empty run recalls should be 0: pr=%v r=%v", r.ProvenRecall, r.Recall)
	}
	if r.Precision != 1.0 {
		t.Errorf("no findings → precision 1.0, got %v", r.Precision)
	}
	if r.Pass(0.5) {
		t.Error("empty run must not pass a 0.5 threshold")
	}
	if !r.Pass(0) {
		t.Error("threshold 0 should always pass")
	}
}

func TestScorePerfectProven(t *testing.T) {
	spec := testSpec()
	actuals := []ActualFinding{
		{VulnClass: "idor", Validation: "proven"},
		{VulnClass: "ssrf", Validation: "proven"},
		{VulnClass: "info-leak", Validation: "proven"},
	}
	r := Score(spec, actuals)
	if r.ProvenRecall != 1.0 || !r.Pass(1.0) {
		t.Errorf("perfect proven run: proven_recall=%v", r.ProvenRecall)
	}
	if r.WeightedScore != 1.0 {
		t.Errorf("weighted = %v, want 1.0", r.WeightedScore)
	}
}

func TestSpecValidate(t *testing.T) {
	if err := (&Spec{Name: "x"}).Validate(); err == nil {
		t.Error("spec with no expected should be invalid")
	}
	if err := (&Spec{Expected: []Expected{{VulnClass: "x"}}}).Validate(); err == nil {
		t.Error("spec with no name should be invalid")
	}
	dup := &Spec{Name: "d", Expected: []Expected{{ID: "a", VulnClass: "x"}, {ID: "a", VulnClass: "y"}}}
	if err := dup.Validate(); err == nil {
		t.Error("duplicate expected id should be invalid")
	}
	ok := &Spec{Name: "d", Expected: []Expected{{VulnClass: "idor"}}}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid spec rejected: %v", err)
	}
}
