package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	onchainqa "github.com/Jest-Test-Team/onchain-qa/go"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
)

// GoPlus is the GoPlus Security malicious address API. It needs no key on the free plan.
//
// GET https://api.gopluslabs.io/api/v1/address_security/{address}?chain_id={id}
// https://docs.gopluslabs.io/reference/addresscontractusingget_1
type GoPlus struct {
	BaseURL string
	Client  *http.Client
	// Bench is GoPlus's benchmark per chain. It rates every answer, and on a chain where GoPlus
	// flags few known-bad addresses, a "no record" carries a caveat saying so.
	Bench    map[string]ChainBench
	Measured string
}

func NewGoPlus(client *http.Client) *GoPlus {
	b := LoadBenchmark()
	return &GoPlus{BaseURL: "https://api.gopluslabs.io", Client: client, Bench: b.Providers["goplus"], Measured: b.Measured}
}

func (g *GoPlus) Info() lookup.Info {
	return lookup.Info{
		ID:       "goplus",
		Name:     "GoPlus Security",
		Checks:   "惡意地址標籤：釣魚、詐騙、洗錢、駭客攻擊、制裁等（GoPlus 與合作夥伴的資料）",
		CacheFor: time.Hour,
	}
}

// goplusChains maps a chain or EVM network to GoPlus's chain_id. Bitcoin is not supported.
var goplusChains = map[string]string{
	onchainqa.ChainTron: "tron",
	onchainqa.ChainSol:  "solana",
	"ethereum":          "1",
	"bsc":               "56",
	"polygon":           "137",
	"arbitrum":          "42161",
	"base":              "8453",
	"optimism":          "10",
	"avalanche":         "43114",
}

// GoPlusChainID returns GoPlus's chain_id for a query, or false if GoPlus does not cover it.
func GoPlusChainID(q lookup.Query) (string, bool) {
	key := q.Chain
	if q.Chain == onchainqa.ChainEVM {
		key = q.Network
	}
	id, ok := goplusChains[key]
	return id, ok
}

// goplusRisks are the result fields that mark a risk ("1" = true), in display order.
// contract_address is left out: being a contract is not a risk.
var goplusRisks = []struct{ field, label string }{
	{"sanctioned", "制裁名單"},
	{"phishing_activities", "釣魚"},
	{"stealing_attack", "盜竊攻擊"},
	{"cybercrime", "網路犯罪"},
	{"financial_crime", "金融犯罪"},
	{"money_laundering", "洗錢"},
	{"blackmail_activities", "勒索"},
	{"darkweb_transactions", "暗網交易"},
	{"mixer", "混幣器"},
	{"honeypot_related_address", "蜜罐代幣相關"},
	{"fake_token", "假冒代幣"},
	{"fake_kyc", "假 KYC"},
	{"malicious_mining_activities", "惡意挖礦"},
	{"gas_abuse", "濫用手續費"},
	{"fake_standard_interface", "不符標準的合約介面"},
	{"reinit", "合約可被重新部署"},
	{"blacklist_doubt", "疑似惡意"},
}

// goplusRateLimited is the response code GoPlus returns, with HTTP 200, when calls come too fast.
const goplusRateLimited = 4029

// ErrRateLimited is returned by Query when GoPlus refuses because calls come too fast.
var ErrRateLimited = errors.New("GoPlus rate limit")

// GoPlusAnswer is GoPlus's raw response. Code 1 means it answered; any other code is a refusal.
type GoPlusAnswer struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Result  map[string]any `json:"result"`
}

// Findings lists the risk labels set in an answer.
func (a GoPlusAnswer) Findings() []lookup.Finding {
	var findings []lookup.Finding
	for _, r := range goplusRisks {
		if text(a.Result[r.field]) == "1" {
			findings = append(findings, lookup.Finding{Label: r.label})
		}
	}
	if n, _ := strconv.Atoi(text(a.Result["number_of_malicious_contracts_created"])); n > 0 {
		findings = append(findings, lookup.Finding{Label: "建立過惡意合約", Detail: fmt.Sprintf("%d 個", n)})
	}
	return findings
}

// Query sends address to GoPlus exactly as given. It returns ErrRateLimited when throttled and
// another error when the request itself failed; a refusal is an answer with Code != 1.
func (g *GoPlus) Query(ctx context.Context, chainID, address string) (GoPlusAnswer, error) {
	u := fmt.Sprintf("%s/api/v1/address_security/%s?chain_id=%s",
		g.BaseURL, url.PathEscape(address), url.QueryEscape(chainID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return GoPlusAnswer{}, err
	}
	var a GoPlusAnswer
	status, err := do(g.Client, req, &a)
	switch {
	// GoPlus reports its rate limit as HTTP 200 with code 4029 ("too many requests").
	case status == http.StatusTooManyRequests || (err == nil && a.Code == goplusRateLimited):
		return a, ErrRateLimited
	case err != nil:
		return a, err
	}
	return a, nil
}

func (g *GoPlus) Lookup(ctx context.Context, q lookup.Query) lookup.Result {
	chainID, ok := GoPlusChainID(q)
	if !ok {
		return lookup.Result{Status: lookup.StatusUnsupported, Summary: "GoPlus 不支援這條鏈的地址查詢"}
	}
	a, err := g.Query(ctx, chainID, q.Address)
	switch {
	case errors.Is(err, ErrRateLimited):
		return lookup.Result{Status: lookup.StatusQuotaExceeded, Summary: "GoPlus 的查詢次數暫時用完了，請稍後再試"}
	case err != nil:
		return failed(err)
	case a.Code != 1:
		return lookup.Result{Status: lookup.StatusError, Summary: "GoPlus 回傳錯誤：" + a.Message}
	}

	findings := a.Findings()
	source := ""
	if s := text(a.Result["data_source"]); s != "" {
		parts := strings.Split(s, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		source = "資料來源：" + strings.Join(parts, "、") + "。"
	}
	res := lookup.Result{Findings: findings, Link: "https://gopluslabs.io/"}
	bench, benched := g.Bench[q.Chain]
	if benched {
		res.Trust = bench.Trust(lookup.ChainNames[q.Chain], g.Measured)
	}
	if len(findings) > 0 {
		res.Status = lookup.StatusFlagged
		res.Summary = fmt.Sprintf("有 %d 項風險標籤。%s", len(findings), source)
	} else {
		res.Status = lookup.StatusNoRecord
		res.Summary = "GoPlus 沒有這個地址的惡意紀錄。這不代表地址安全，只代表它不在 GoPlus 的資料裡。"
		if benched && bench.LowDetection() {
			res.Caveat = fmt.Sprintf("實測：OFAC 制裁名單上的 %s 地址抽查 %d 個，GoPlus 只標記了 %d 個（%s 測量）。在這條鏈上，它的「沒有紀錄」參考價值很低。",
				lookup.ChainNames[q.Chain], bench.KnownBad.Checked, bench.KnownBad.Flagged, g.Measured)
		}
	}
	res.Summary = strings.TrimSpace(res.Summary)
	return res
}

func failed(err error) lookup.Result {
	return lookup.Result{Status: lookup.StatusError, Summary: "查詢失敗：" + err.Error()}
}
