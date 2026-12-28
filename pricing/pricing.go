// Package pricing turns LLM token counts into an estimated USD cost (P7). Prices
// are USD per 1,000,000 tokens, per rate class (input / output / cache-read /
// cache-write). Built-in defaults are APPROXIMATE public list prices as a starting
// point; an operator overrides them (e.g. to match a negotiated contract or a new
// model) via the editable pricing setting — see Merge.
package pricing

import (
	"sort"
	"strings"
)

// ModelPrice is the USD-per-million-tokens rate for a model, by rate class.
type ModelPrice struct {
	Input      float64 `json:"input"`
	Output     float64 `json:"output"`
	CacheRead  float64 `json:"cache_read"`
	CacheWrite float64 `json:"cache_write"`
}

// Prices maps a model name (or a prefix of one) to its rate. Lookup is exact-first,
// then longest-prefix, so "claude-opus-4-8-20250101" matches a "claude-opus" entry.
type Prices map[string]ModelPrice

// defaultPrices are approximate public list prices (USD / 1M tokens) as of the
// knowledge cutoff, keyed by model-name prefix. They are a starting point only —
// override them in the pricing setting to match reality. Unknown models cost 0 and
// are reported as unpriced, never silently guessed.
var defaultPrices = Prices{
	"claude-opus":   {Input: 15, Output: 75, CacheRead: 1.5, CacheWrite: 18.75},
	"claude-sonnet": {Input: 3, Output: 15, CacheRead: 0.3, CacheWrite: 3.75},
	"claude-haiku":  {Input: 0.8, Output: 4, CacheRead: 0.08, CacheWrite: 1},
	"gpt-4o-mini":   {Input: 0.15, Output: 0.6, CacheRead: 0.075},
	"gpt-4o":        {Input: 2.5, Output: 10, CacheRead: 1.25},
	"gpt-4.1":       {Input: 2, Output: 8, CacheRead: 0.5},
	"gpt-5-mini":    {Input: 0.25, Output: 2, CacheRead: 0.025},
	"gpt-5":         {Input: 1.25, Output: 10, CacheRead: 0.125},
	"o3":            {Input: 2, Output: 8, CacheRead: 0.5},
}

// Defaults returns a copy of the built-in default price table.
func Defaults() Prices {
	out := make(Prices, len(defaultPrices))
	for k, v := range defaultPrices {
		out[k] = v
	}
	return out
}

// Merge overlays an operator override on top of the defaults (override wins per
// key). A nil/empty override yields the defaults unchanged.
func Merge(override Prices) Prices {
	out := Defaults()
	for k, v := range override {
		out[normalize(k)] = v
	}
	return out
}

func normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Lookup returns the price for a model: an exact (normalized) match first, else the
// entry whose key is the longest prefix of the model name. matched=false means the
// model is unpriced.
func (p Prices) Lookup(model string) (ModelPrice, bool) {
	m := normalize(model)
	if mp, ok := p[m]; ok {
		return mp, true
	}
	// longest-prefix match: sort keys by length desc so the most specific wins
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		if k != "" && strings.HasPrefix(m, k) {
			return p[k], true
		}
	}
	return ModelPrice{}, false
}

// Cost returns the USD cost of the given token counts for a model, and whether the
// model was priced. Unpriced models return (0, false).
func (p Prices) Cost(model string, input, output, cacheRead, cacheWrite int) (float64, bool) {
	mp, ok := p.Lookup(model)
	if !ok {
		return 0, false
	}
	const perM = 1_000_000.0
	cost := float64(input)*mp.Input/perM +
		float64(output)*mp.Output/perM +
		float64(cacheRead)*mp.CacheRead/perM +
		float64(cacheWrite)*mp.CacheWrite/perM
	return cost, true
}
