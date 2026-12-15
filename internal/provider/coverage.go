package provider

import (
	_ "embed"
	"encoding/json"
)

// goplusCoverageJSON is the latest measurement of how well GoPlus flags known-bad addresses on
// each chain, written by `go run ./cmd/coverage`.
//
//go:embed goplus_coverage.json
var goplusCoverageJSON []byte

// Coverage is a measurement of a provider's detection rate on addresses known to be bad: the
// addresses on the OFAC sanctions list, which a provider with a "sanctioned" label should flag.
type Coverage struct {
	Measured string                   `json:"measured"`
	Source   string                   `json:"source"`
	Chains   map[string]ChainCoverage `json:"chains"`
}

// ChainCoverage is the result for one chain.
type ChainCoverage struct {
	Checked int `json:"checked"`
	Flagged int `json:"flagged"`
}

// Low reports whether the provider flagged fewer than half of the known-bad addresses checked.
func (c ChainCoverage) Low() bool {
	return c.Checked > 0 && c.Flagged*2 < c.Checked
}

// GoPlusCoverage returns the embedded measurement. A missing or broken file gives an empty one,
// which adds no caveats.
func GoPlusCoverage() Coverage {
	var c Coverage
	_ = json.Unmarshal(goplusCoverageJSON, &c)
	return c
}
