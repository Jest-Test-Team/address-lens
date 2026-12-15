// Package lookup sends one address to several screening providers at once and collects their
// answers side by side.
//
// The central rule: a provider that has nothing on an address reports StatusNoRecord, never
// "safe". "We have no data" and "we checked and it is clean" are different answers, and a
// screening tool that shows them the same way misleads its users. There is deliberately no
// status for "safe".
package lookup

import (
	"context"
	"time"
)

// Status is a provider's answer for one address.
type Status string

const (
	// StatusFlagged: the provider has a risk record for the address.
	StatusFlagged Status = "flagged"
	// StatusNoRecord: the provider has nothing on the address. This is NOT a clean bill of health.
	StatusNoRecord Status = "no_record"
	// StatusUnsupported: the provider does not cover this chain.
	StatusUnsupported Status = "unsupported"
	// StatusNotConfigured: the provider needs an API key that is not set.
	StatusNotConfigured Status = "not_configured"
	// StatusQuotaExceeded: the provider's usage limit is used up for now.
	StatusQuotaExceeded Status = "quota_exceeded"
	// StatusError: the request failed (timeout, bad response, rejected key).
	StatusError Status = "error"
)

// Finding is one thing a provider reported about an address.
type Finding struct {
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
}

// Result is one provider's answer.
type Result struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	Checks   string `json:"checks"`
	Status   Status `json:"status"`
	Summary  string `json:"summary"`
	// Caveat warns that this answer carries little weight, e.g. a "no record" from a provider
	// measured to cover this chain poorly.
	Caveat string `json:"caveat,omitempty"`
	// Trust is how far this source's answers can be relied on, on this chain. Only set on real
	// answers (flagged or no record).
	Trust    *Trust    `json:"trust,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
	// Link opens the address, or the provider's own tool, on the provider's website.
	Link      string    `json:"link,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	Cached    bool      `json:"cached"`
}

// Trust levels. A source is only rated where there is evidence: a benchmark against addresses
// whose right answers are known, or the source being the authoritative list itself.
const (
	TrustHigh     = "high"
	TrustMedium   = "medium"
	TrustLow      = "low"
	TrustOfficial = "official"
	TrustUntested = "untested"
)

// Trust rates a source on one chain, with the evidence behind the rating.
type Trust struct {
	Level   string   `json:"level"`
	Label   string   `json:"label"`
	Reasons []string `json:"reasons,omitempty"`
}

// Consensus levels.
const (
	ConsensusDisagree    = "disagree"
	ConsensusAllFlagged  = "all_flagged"
	ConsensusNoneFlagged = "none_flagged"
	ConsensusSingle      = "single"
	ConsensusNone        = "none"
)

// Consensus compares the sources that gave a definite answer (flagged or no record). It does not
// say which source is right: there is no ground truth for an arbitrary address. It says whether
// they agree, because a disagreement is where a closer look pays off.
type Consensus struct {
	Level   string `json:"level"`
	Message string `json:"message"`
}

// Query is a validated address and the chain to look it up on.
type Query struct {
	Address string
	// Chain is "tron", "evm", "btc" or "sol", as detected by onchain-qa.
	Chain string
	// Network is the EVM network ("ethereum", "bsc", …); empty for other chains.
	Network string
}

// Info describes a provider independently of any lookup.
type Info struct {
	ID     string
	Name   string
	Checks string
	// CacheFor is how long an answer stays valid. Providers with small quotas cache longer.
	CacheFor time.Duration
}

// Provider is one screening service.
type Provider interface {
	Info() Info
	// Lookup returns the provider's answer. It reports failures as a Result with StatusError or
	// StatusQuotaExceeded rather than an error, so one failing provider never hides the others.
	// Status, Summary, Findings and Link are filled in; the rest is set by the Service.
	Lookup(ctx context.Context, q Query) Result
}

// Networks are the EVM networks a lookup can target, in display order. The first is the default.
var Networks = []Network{
	{ID: "ethereum", Name: "Ethereum"},
	{ID: "bsc", Name: "BNB Smart Chain"},
	{ID: "polygon", Name: "Polygon"},
	{ID: "arbitrum", Name: "Arbitrum"},
	{ID: "base", Name: "Base"},
	{ID: "optimism", Name: "Optimism"},
	{ID: "avalanche", Name: "Avalanche C-Chain"},
}

// Network is an EVM network.
type Network struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// IsNetwork reports whether id is a known EVM network.
func IsNetwork(id string) bool {
	for _, n := range Networks {
		if n.ID == id {
			return true
		}
	}
	return false
}
