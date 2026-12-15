package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
)

// Chainabuse is the Chainabuse reports API (run by TRM Labs): scams reported by the community.
// It needs an API key (CHAINABUSE_API_KEY), sent as the HTTP basic-auth username.
//
// A standard key allows about 10 calls a month, so answers are cached for a day, and after a
// rate-limit response the provider stops calling for an hour.
//
// GET https://api.chainabuse.com/v0/reports?address={address}
// https://chainabuse.readme.io/reference/reports-1
type Chainabuse struct {
	BaseURL string
	APIKey  string
	Client  *http.Client
	Now     func() time.Time

	mu           sync.Mutex
	blockedUntil time.Time
}

func NewChainabuse(apiKey string, client *http.Client) *Chainabuse {
	return &Chainabuse{BaseURL: "https://api.chainabuse.com", APIKey: apiKey, Client: client, Now: time.Now}
}

func (c *Chainabuse) Info() lookup.Info {
	return lookup.Info{
		ID:       "chainabuse",
		Name:     "Chainabuse",
		Checks:   "社群回報的詐騙案件（由 TRM Labs 營運）。只有被回報過的地址才查得到。",
		CacheFor: 24 * time.Hour,
	}
}

// scamCategories translates the categories most often seen; others are shown as reported.
var scamCategories = map[string]string{
	"PHISHING":         "釣魚",
	"RUG_PULL":         "捲款跑路（Rug pull）",
	"IMPERSONATION":    "冒充身分",
	"ROMANCE":          "感情詐騙",
	"PIGBUTCHERING":    "殺豬盤",
	"SEXTORTION":       "性勒索",
	"RANSOMWARE":       "勒索軟體",
	"FAKE_PROJECT":     "假投資項目",
	"AIRDROP":          "假空投",
	"CONTRACT_EXPLOIT": "合約漏洞攻擊",
	"OTHER":            "其他",
}

func categoryLabel(c string) string {
	if l, ok := scamCategories[c]; ok {
		return l
	}
	if c == "" {
		return "未分類"
	}
	return strings.ReplaceAll(c, "_", " ")
}

// chainabuseTrust: Chainabuse is not benchmarked, and the card says why.
var chainabuseTrust = &lookup.Trust{Level: lookup.TrustUntested, Label: "未測", Reasons: []string{
	"免費額度一個月約 10 次，不足以做基準測試",
	"只有被回報過的地址才查得到；回報代表有人檢舉，不一定經過查證",
}}

func (c *Chainabuse) Lookup(ctx context.Context, q lookup.Query) lookup.Result {
	link := "https://www.chainabuse.com/address/" + url.PathEscape(q.Address)
	if c.APIKey == "" {
		return lookup.Result{Status: lookup.StatusNotConfigured, Summary: "尚未設定 Chainabuse API key：可以直接到官網查看", Link: link}
	}
	quota := lookup.Result{Status: lookup.StatusQuotaExceeded, Summary: "Chainabuse 的查詢額度已用完：請到官網查看這個地址", Link: link}
	c.mu.Lock()
	blocked := c.Now().Before(c.blockedUntil)
	c.mu.Unlock()
	if blocked {
		return quota
	}

	u := fmt.Sprintf("%s/v0/reports?address=%s&perPage=50", c.BaseURL, url.QueryEscape(q.Address))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return failed(err)
	}
	req.SetBasicAuth(c.APIKey, "")
	var body struct {
		Count   int `json:"count"`
		Reports []struct {
			CreatedAt    time.Time `json:"createdAt"`
			Trusted      bool      `json:"trusted"`
			Checked      bool      `json:"checked"`
			ScamCategory string    `json:"scamCategory"`
		} `json:"reports"`
	}
	status, err := do(c.Client, req, &body)
	switch {
	case status == http.StatusTooManyRequests:
		c.mu.Lock()
		c.blockedUntil = c.Now().Add(time.Hour)
		c.mu.Unlock()
		return quota
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return lookup.Result{Status: lookup.StatusError, Summary: "Chainabuse 拒絕了 API key：請確認 key 是否正確", Link: link}
	case err != nil:
		r := failed(err)
		r.Link = link
		return r
	}

	total := body.Count
	if total < len(body.Reports) {
		total = len(body.Reports)
	}
	if total == 0 {
		return lookup.Result{
			Status:  lookup.StatusNoRecord,
			Summary: "Chainabuse 上沒有人回報過這個地址。沒有回報不代表安全：很多詐騙從來沒被回報。",
			Link:    link,
			Trust:   chainabuseTrust,
		}
	}

	counts := map[string]int{}
	checked := 0
	var latest time.Time
	for _, r := range body.Reports {
		counts[r.ScamCategory]++
		if r.Checked || r.Trusted {
			checked++
		}
		if r.CreatedAt.After(latest) {
			latest = r.CreatedAt
		}
	}
	cats := make([]string, 0, len(counts))
	for k := range counts {
		cats = append(cats, k)
	}
	sort.Slice(cats, func(i, j int) bool {
		if counts[cats[i]] != counts[cats[j]] {
			return counts[cats[i]] > counts[cats[j]]
		}
		return cats[i] < cats[j]
	})
	findings := make([]lookup.Finding, 0, len(cats)+1)
	for _, k := range cats {
		findings = append(findings, lookup.Finding{Label: categoryLabel(k), Detail: fmt.Sprintf("%d 筆", counts[k])})
	}
	if checked > 0 {
		findings = append(findings, lookup.Finding{Label: "經過驗證或可信回報者提交", Detail: fmt.Sprintf("%d 筆", checked)})
	}
	summary := fmt.Sprintf("有 %d 筆社群詐騙回報。", total)
	if !latest.IsZero() {
		summary += "最近一筆在 " + latest.UTC().Format("2006-01-02") + "。"
	}
	if total > len(body.Reports) {
		summary += fmt.Sprintf("（分類統計只含最近 %d 筆）", len(body.Reports))
	}
	return lookup.Result{Status: lookup.StatusFlagged, Summary: summary, Findings: findings, Link: link, Trust: chainabuseTrust}
}
