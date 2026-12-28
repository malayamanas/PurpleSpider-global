package pricing

import (
	"math"
	"testing"
)

func approx(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestLookupExactAndPrefix(t *testing.T) {
	p := Defaults()
	// exact
	if _, ok := p.Lookup("gpt-4o"); !ok {
		t.Error("gpt-4o should be priced")
	}
	// versioned model matches by prefix
	mp, ok := p.Lookup("claude-opus-4-8-20250101")
	if !ok || mp.Input != 15 {
		t.Errorf("versioned opus should match claude-opus: %+v ok=%v", mp, ok)
	}
	// longest-prefix: gpt-4o-mini must win over gpt-4o
	m2, _ := p.Lookup("gpt-4o-mini-2024")
	if m2.Input != 0.15 {
		t.Errorf("gpt-4o-mini should win longest-prefix, got input=%v", m2.Input)
	}
	// gpt-5-mini vs gpt-5
	m3, _ := p.Lookup("gpt-5-mini")
	if m3.Input != 0.25 {
		t.Errorf("gpt-5-mini should win over gpt-5, got %v", m3.Input)
	}
	// unknown model is unpriced
	if _, ok := p.Lookup("llama-3-70b"); ok {
		t.Error("unknown model should be unpriced")
	}
}

func TestCost(t *testing.T) {
	p := Defaults()
	// 1M input + 1M output on sonnet (3 + 15) = $18
	c, ok := p.Cost("claude-sonnet-4", 1_000_000, 1_000_000, 0, 0)
	if !ok || !approx(c, 18) {
		t.Errorf("sonnet cost = %v ok=%v, want 18", c, ok)
	}
	// cache read/write priced too: 2M cache-read on opus @1.5 = $3
	c2, _ := p.Cost("claude-opus-4-8", 0, 0, 2_000_000, 0)
	if !approx(c2, 3) {
		t.Errorf("opus cache-read cost = %v, want 3", c2)
	}
	// unpriced model → 0, false
	if c3, ok := p.Cost("mystery-model", 1_000_000, 0, 0, 0); ok || c3 != 0 {
		t.Errorf("unpriced cost = %v ok=%v, want 0,false", c3, ok)
	}
}

func TestMergeOverride(t *testing.T) {
	// operator overrides opus and adds a new model
	override := Prices{
		"claude-opus":  {Input: 10, Output: 40},
		"Custom-Model": {Input: 1, Output: 2},
	}
	p := Merge(override)
	if mp, _ := p.Lookup("claude-opus-4-8"); mp.Input != 10 || mp.Output != 40 {
		t.Errorf("override not applied: %+v", mp)
	}
	// key normalized (case-insensitive)
	if mp, ok := p.Lookup("custom-model-v2"); !ok || mp.Input != 1 {
		t.Errorf("added model (normalized) not found: %+v ok=%v", mp, ok)
	}
	// untouched default survives
	if mp, _ := p.Lookup("claude-haiku"); mp.Input != 0.8 {
		t.Errorf("default haiku clobbered: %+v", mp)
	}
}
