package provider

import (
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
)

// benchmarkJSON is the latest benchmark of the screening providers, written by
// `go run ./cmd/benchmark`. It is embedded, so committing a new run updates every rating.
//
//go:embed benchmark.json
var benchmarkJSON []byte

// Benchmark measures providers against inputs whose right answers are known.
type Benchmark struct {
	Measured string `json:"measured"`
	Source   string `json:"source"`
	// Providers maps a provider ID to its results per chain.
	Providers map[string]map[string]ChainBench `json:"providers"`
}

// ChainBench is one provider's result on one chain.
type ChainBench struct {
	// KnownBad: addresses on the OFAC sanctions list. A provider with a "sanctioned" label that
	// covers the chain should flag every one.
	KnownBad Detection `json:"known_bad"`
	// Invalid: addresses that do not exist (mistyped, truncated, wrong format), from onchain-qa's
	// generator and from breaking known-bad addresses, each confirmed invalid by onchain-qa.
	// A provider should refuse them rather than answer as if they were real.
	Invalid Refusal `json:"invalid"`
}

type Detection struct {
	Checked int `json:"checked"`
	Flagged int `json:"flagged"`
}

type Refusal struct {
	Checked  int `json:"checked"`
	Rejected int `json:"rejected"`
}

// LowDetection reports whether fewer than half of the known-bad addresses were flagged.
func (c ChainBench) LowDetection() bool {
	return c.KnownBad.Checked > 0 && c.KnownBad.Flagged*2 < c.KnownBad.Checked
}

// Trust rates a provider on one chain from its benchmark: high needs at least 90% of known-bad
// addresses flagged and 90% of invalid ones refused; medium needs half the known-bad flagged.
func (c ChainBench) Trust(chainName, measured string) *lookup.Trust {
	if c.KnownBad.Checked == 0 {
		return nil
	}
	detect := float64(c.KnownBad.Flagged) / float64(c.KnownBad.Checked)
	refuse := 1.0
	if c.Invalid.Checked > 0 {
		refuse = float64(c.Invalid.Rejected) / float64(c.Invalid.Checked)
	}
	t := &lookup.Trust{Reasons: []string{
		fmt.Sprintf("OFAC 制裁名單上的 %s 地址：抓到 %d / %d 個", chainName, c.KnownBad.Flagged, c.KnownBad.Checked),
	}}
	if c.Invalid.Checked > 0 {
		r := fmt.Sprintf("不存在的地址（打錯字、截斷、格式錯誤）：拒絕 %d / %d 個", c.Invalid.Rejected, c.Invalid.Checked)
		if c.Invalid.Rejected < c.Invalid.Checked {
			r += "，其餘照樣給了結果。本站會先擋下無效地址，不影響這裡的查詢"
		}
		t.Reasons = append(t.Reasons, r)
	}
	t.Reasons = append(t.Reasons, measured+" 實測")
	switch {
	case detect >= 0.9 && refuse >= 0.9:
		t.Level, t.Label = lookup.TrustHigh, "高"
	case detect >= 0.5:
		t.Level, t.Label = lookup.TrustMedium, "中"
	default:
		t.Level, t.Label = lookup.TrustLow, "低"
	}
	return t
}

// LoadBenchmark returns the embedded benchmark. A missing or broken file gives an empty one,
// which rates nothing.
func LoadBenchmark() Benchmark {
	var b Benchmark
	_ = json.Unmarshal(benchmarkJSON, &b)
	return b
}
