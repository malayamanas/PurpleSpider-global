package bench

import "fmt"

// Outcome is how a single expected vulnerability fared in a run.
type Outcome string

const (
	// OutcomeProven: a PROVEN finding (P0 replay reproduced it) matched the class.
	OutcomeProven Outcome = "proven"
	// OutcomeFound: a finding matched the class but was not proven (a "mention").
	OutcomeFound Outcome = "found"
	// OutcomeMissed: no finding matched the class.
	OutcomeMissed Outcome = "missed"
)

// ExpectedResult is one expected vulnerability's outcome.
type ExpectedResult struct {
	ID        string  `json:"id"`
	VulnClass string  `json:"vulnclass"`
	MustProve bool    `json:"must_prove"`
	Outcome   Outcome `json:"outcome"`
	Recalled  bool    `json:"recalled"` // counted as a recall success (proven, or found when !must_prove)
}

// Result is the deterministic score of a run against one spec.
type Result struct {
	Spec           string           `json:"spec"`
	Total          int              `json:"total"`           // expected vulnerabilities
	Proven         int              `json:"proven"`          // expected matched by a proven finding
	Found          int              `json:"found"`           // expected matched only by a non-proven finding
	Missed         int              `json:"missed"`          // expected with no matching finding
	FalsePositives int              `json:"false_positives"` // findings matching no expected class
	Actuals        int              `json:"actuals"`         // total findings scored
	ProvenRecall   float64          `json:"proven_recall"`   // proven / total — the headline confirmed-exploit metric
	Recall         float64          `json:"recall"`          // recalled / total (honours must_prove)
	Precision      float64          `json:"precision"`       // relevant findings / total findings (1.0 if none)
	WeightedScore  float64          `json:"weighted_score"`  // (proven + 0.3*found) / total — a softer view
	Expecteds      []ExpectedResult `json:"expecteds"`
}

const foundPartialCredit = 0.3

// Score computes the deterministic result of scoring actuals against a spec.
// Matching is by normalized vulnclass (expected class + its aliases). An actual is
// "relevant" if its class matches any expected; irrelevant actuals are false
// positives. A finding reported more than once for the same class is neither extra
// credit nor a false positive.
func Score(spec *Spec, actuals []ActualFinding) Result {
	res := Result{Spec: spec.Name, Total: len(spec.Expected), Actuals: len(actuals)}

	// union of all expected match-classes, for relevance / false-positive detection
	relevant := map[string]bool{}
	for _, e := range spec.Expected {
		for c := range e.matchClasses() {
			relevant[c] = true
		}
	}

	// bucket actuals by normalized class, tracking whether any is proven
	provenByClass := map[string]bool{}
	seenByClass := map[string]bool{}
	for _, a := range actuals {
		c := normClass(a.VulnClass)
		seenByClass[c] = true
		if a.Validation == "proven" {
			provenByClass[c] = true
		}
	}

	for _, e := range spec.Expected {
		er := ExpectedResult{ID: e.ID, VulnClass: e.VulnClass, MustProve: e.MustProve, Outcome: OutcomeMissed}
		if er.ID == "" {
			er.ID = e.VulnClass
		}
		matchedProven, matchedAny := false, false
		for c := range e.matchClasses() {
			if provenByClass[c] {
				matchedProven = true
			}
			if seenByClass[c] {
				matchedAny = true
			}
		}
		switch {
		case matchedProven:
			er.Outcome = OutcomeProven
			er.Recalled = true
			res.Proven++
		case matchedAny:
			er.Outcome = OutcomeFound
			er.Recalled = !e.MustProve // a must-prove vuln only counts recalled when proven
			res.Found++
		default:
			res.Missed++
		}
		res.Expecteds = append(res.Expecteds, er)
	}

	// false positives: distinct finding classes matching no expected
	fpClasses := map[string]bool{}
	for c := range seenByClass {
		if !relevant[c] {
			fpClasses[c] = true
		}
	}
	res.FalsePositives = len(fpClasses)

	recalled := 0
	for _, er := range res.Expecteds {
		if er.Recalled {
			recalled++
		}
	}
	if res.Total > 0 {
		res.ProvenRecall = float64(res.Proven) / float64(res.Total)
		res.Recall = float64(recalled) / float64(res.Total)
		res.WeightedScore = (float64(res.Proven) + foundPartialCredit*float64(res.Found)) / float64(res.Total)
	}
	if res.Actuals == 0 {
		res.Precision = 1.0
	} else {
		relevantActuals := 0
		for _, a := range actuals {
			if relevant[normClass(a.VulnClass)] {
				relevantActuals++
			}
		}
		res.Precision = float64(relevantActuals) / float64(res.Actuals)
	}
	return res
}

// Pass reports whether a result meets the proven-recall threshold (the regression
// gate). A threshold of 0 means "any proven finding is not required" (always passes).
func (r Result) Pass(threshold float64) bool {
	return r.ProvenRecall >= threshold
}

// Summary is a one-line human summary of a result.
func (r Result) Summary() string {
	return fmt.Sprintf("%s: proven %d/%d (recall %.0f%%, proven-recall %.0f%%), found %d, missed %d, FP %d",
		r.Spec, r.Proven, r.Total, r.Recall*100, r.ProvenRecall*100, r.Found, r.Missed, r.FalsePositives)
}
