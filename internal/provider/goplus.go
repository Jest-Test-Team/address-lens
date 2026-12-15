package provider

import (
	"context"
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
	// Coverage is the measured detection rate per chain. On a chain where it is low, a "no record"
	// answer carries a caveat saying so.
	Coverage Coverage
}

func NewGoPlus(client *http.Client) *GoPlus {
	return &GoPlus{BaseURL: "https://api.gopluslabs.io", Client: client, Coverage: GoPlusCoverage()}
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

func (g *GoPlus) Lookup(ctx context.Context, q lookup.Query) lookup.Result {
	key := q.Chain
	if q.Chain == onchainqa.ChainEVM {
		key = q.Network
	}
	chainID, ok := goplusChains[key]
	if !ok {
		return lookup.Result{Status: lookup.StatusUnsupported, Summary: "GoPlus 不支援這條鏈的地址查詢"}
	}
	u := fmt.Sprintf("%s/api/v1/address_security/%s?chain_id=%s",
		g.BaseURL, url.PathEscape(q.Address), url.QueryEscape(chainID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return failed(err)
	}
	var body struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Result  map[string]any `json:"result"`
	}
	status, err := do(g.Client, req, &body)
	switch {
	// GoPlus reports its rate limit as HTTP 200 with code 4029 ("too many requests").
	case status == http.StatusTooManyRequests || (err == nil && body.Code == goplusRateLimited):
		return lookup.Result{Status: lookup.StatusQuotaExceeded, Summary: "GoPlus 的查詢次數暫時用完了，請稍後再試"}
	case err != nil:
		return failed(err)
	case body.Code != 1:
		return lookup.Result{Status: lookup.StatusError, Summary: "GoPlus 回傳錯誤：" + body.Message}
	}

	var findings []lookup.Finding
	for _, r := range goplusRisks {
		if text(body.Result[r.field]) == "1" {
			findings = append(findings, lookup.Finding{Label: r.label})
		}
	}
	if n, _ := strconv.Atoi(text(body.Result["number_of_malicious_contracts_created"])); n > 0 {
		findings = append(findings, lookup.Finding{Label: "建立過惡意合約", Detail: fmt.Sprintf("%d 個", n)})
	}
	source := ""
	if s := text(body.Result["data_source"]); s != "" {
		parts := strings.Split(s, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		source = "資料來源：" + strings.Join(parts, "、") + "。"
	}
	res := lookup.Result{Findings: findings, Link: "https://gopluslabs.io/"}
	if len(findings) > 0 {
		res.Status = lookup.StatusFlagged
		res.Summary = fmt.Sprintf("有 %d 項風險標籤。%s", len(findings), source)
	} else {
		res.Status = lookup.StatusNoRecord
		res.Summary = "GoPlus 沒有這個地址的惡意紀錄。這不代表地址安全，只代表它不在 GoPlus 的資料裡。"
		if c, ok := g.Coverage.Chains[q.Chain]; ok && c.Low() {
			res.Caveat = fmt.Sprintf("實測：OFAC 制裁名單上的 %s 地址抽查 %d 個，GoPlus 只標記了 %d 個（%s 測量）。在這條鏈上，它的「沒有紀錄」參考價值很低。",
				lookup.ChainNames[q.Chain], c.Checked, c.Flagged, g.Coverage.Measured)
		}
	}
	res.Summary = strings.TrimSpace(res.Summary)
	return res
}

func failed(err error) lookup.Result {
	return lookup.Result{Status: lookup.StatusError, Summary: "查詢失敗：" + err.Error()}
}
