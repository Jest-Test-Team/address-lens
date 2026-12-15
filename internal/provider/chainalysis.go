package provider

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
)

// Chainalysis is the free Chainalysis sanctions screening API. It answers one question: is the
// address on a sanctions list. It needs a free API key (CHAINALYSIS_API_KEY).
//
// GET https://public.chainalysis.com/api/v1/address/{address}, header X-API-Key.
// The response lists identifications; an empty list means the address is not sanctioned.
// Docs (key sign-up): https://public.chainalysis.com/docs/index.html
type Chainalysis struct {
	BaseURL string
	APIKey  string
	Client  *http.Client
}

func NewChainalysis(apiKey string, client *http.Client) *Chainalysis {
	return &Chainalysis{BaseURL: "https://public.chainalysis.com", APIKey: apiKey, Client: client}
}

func (c *Chainalysis) Info() lookup.Info {
	return lookup.Info{
		ID:       "chainalysis",
		Name:     "Chainalysis",
		Checks:   "是否在制裁名單上（美國 OFAC、聯合國、歐盟等）。只查制裁，不查詐騙或其他風險。",
		CacheFor: 6 * time.Hour,
	}
}

func (c *Chainalysis) Lookup(ctx context.Context, q lookup.Query) lookup.Result {
	link := "https://www.chainalysis.com/"
	if c.APIKey == "" {
		return lookup.Result{Status: lookup.StatusNotConfigured, Summary: "尚未設定 Chainalysis API key", Link: link}
	}
	u := fmt.Sprintf("%s/api/v1/address/%s", c.BaseURL, url.PathEscape(q.Address))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return failed(err)
	}
	req.Header.Set("X-API-Key", c.APIKey)
	var body struct {
		Identifications []struct {
			Category    string `json:"category"`
			Name        string `json:"name"`
			Description string `json:"description"`
			URL         string `json:"url"`
		} `json:"identifications"`
	}
	status, err := do(c.Client, req, &body)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return lookup.Result{Status: lookup.StatusError, Summary: "Chainalysis 拒絕了 API key：請確認 key 是否正確", Link: link}
	case status == http.StatusTooManyRequests:
		return lookup.Result{Status: lookup.StatusQuotaExceeded, Summary: "Chainalysis 的查詢次數暫時用完了，請稍後再試", Link: link}
	case err != nil:
		r := failed(err)
		r.Link = link
		return r
	}
	if len(body.Identifications) == 0 {
		return lookup.Result{
			Status:  lookup.StatusNoRecord,
			Summary: "不在 Chainalysis 的制裁名單上。這只代表沒有被制裁，不代表沒有詐騙或其他風險。",
			Link:    link,
		}
	}
	findings := make([]lookup.Finding, 0, len(body.Identifications))
	for _, id := range body.Identifications {
		label := id.Name
		if label == "" {
			label = id.Category
		}
		detail := id.Description
		if id.URL != "" {
			if detail != "" {
				detail += " "
			}
			detail += id.URL
		}
		findings = append(findings, lookup.Finding{Label: label, Detail: detail})
	}
	return lookup.Result{
		Status:   lookup.StatusFlagged,
		Summary:  "這個地址在制裁名單上。與它往來可能違反制裁規定。",
		Findings: findings,
		Link:     link,
	}
}
