package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
)

const tronUSDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"

// serve returns a test server that answers every request with status and body, and records the
// last request.
func serve(t *testing.T, status int, body string) (*httptest.Server, **http.Request) {
	t.Helper()
	var last *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last = r
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &last
}

func ctx() context.Context { return context.Background() }

func TestGoPlusFlagged(t *testing.T) {
	srv, last := serve(t, 200, `{"code":1,"message":"OK","result":{
		"phishing_activities":"1","money_laundering":"1","sanctioned":"0","contract_address":"1",
		"number_of_malicious_contracts_created":"2","data_source":"SlowMist,GoPlus"}}`)
	g := &GoPlus{BaseURL: srv.URL, Client: srv.Client()}
	r := g.Lookup(ctx(), lookup.Query{Address: tronUSDT, Chain: "tron"})
	if r.Status != lookup.StatusFlagged {
		t.Fatalf("status %s: %s", r.Status, r.Summary)
	}
	if (*last).URL.Path != "/api/v1/address_security/"+tronUSDT || (*last).URL.Query().Get("chain_id") != "tron" {
		t.Errorf("request %s", (*last).URL)
	}
	labels := []string{}
	for _, f := range r.Findings {
		labels = append(labels, f.Label)
	}
	want := "釣魚,洗錢,建立過惡意合約"
	if strings.Join(labels, ",") != want {
		t.Errorf("findings %v, want %s (contract_address is not a risk)", labels, want)
	}
	if !strings.Contains(r.Summary, "資料來源：SlowMist、GoPlus。") {
		t.Errorf("summary %q should name the data source", r.Summary)
	}
}

func TestGoPlusNoRecordIsNotSafe(t *testing.T) {
	srv, last := serve(t, 200, `{"code":1,"message":"OK","result":{"phishing_activities":"0","data_source":""}}`)
	g := &GoPlus{BaseURL: srv.URL, Client: srv.Client()}
	r := g.Lookup(ctx(), lookup.Query{Address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", Chain: "evm", Network: "bsc"})
	if r.Status != lookup.StatusNoRecord {
		t.Fatalf("status %s", r.Status)
	}
	if !strings.Contains(r.Summary, "不代表地址安全") {
		t.Errorf("a no-record summary must say it is not a clean bill of health: %q", r.Summary)
	}
	if got := (*last).URL.Query().Get("chain_id"); got != "56" {
		t.Errorf("chain_id %q, want 56 for bsc", got)
	}
}

func TestGoPlusNoRecordOnAPoorlyCoveredChainCarriesACaveat(t *testing.T) {
	cov := Coverage{Measured: "2026-12-15", Chains: map[string]ChainCoverage{
		"tron": {Checked: 30, Flagged: 0},
		"evm":  {Checked: 30, Flagged: 30},
	}}
	srv, _ := serve(t, 200, `{"code":1,"message":"ok","result":{"phishing_activities":"0"}}`)
	g := &GoPlus{BaseURL: srv.URL, Client: srv.Client(), Coverage: cov}

	r := g.Lookup(ctx(), lookup.Query{Address: tronUSDT, Chain: "tron"})
	for _, want := range []string{"TRON", "30 個", "0 個", "2026-12-15", "參考價值很低"} {
		if !strings.Contains(r.Caveat, want) {
			t.Errorf("caveat %q lacks %q", r.Caveat, want)
		}
	}
	r = g.Lookup(ctx(), lookup.Query{Address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", Chain: "evm", Network: "ethereum"})
	if r.Caveat != "" {
		t.Errorf("well-covered chain got a caveat: %q", r.Caveat)
	}

	flagged, _ := serve(t, 200, `{"code":1,"message":"ok","result":{"phishing_activities":"1"}}`)
	g.BaseURL, g.Client = flagged.URL, flagged.Client()
	if r := g.Lookup(ctx(), lookup.Query{Address: tronUSDT, Chain: "tron"}); r.Caveat != "" {
		t.Errorf("a flag is meaningful even on a poorly covered chain: %q", r.Caveat)
	}
}

func TestEmbeddedCoverageIsValid(t *testing.T) {
	c := GoPlusCoverage()
	if c.Measured == "" || len(c.Chains) == 0 {
		t.Fatalf("goplus_coverage.json is missing or broken: %+v. Run go run ./cmd/coverage", c)
	}
	for chain, cc := range c.Chains {
		if cc.Checked <= 0 || cc.Flagged > cc.Checked {
			t.Errorf("%s: %+v", chain, cc)
		}
	}
}

func TestGoPlusDoesNotSupportBitcoin(t *testing.T) {
	srv, last := serve(t, 200, `{}`)
	g := &GoPlus{BaseURL: srv.URL, Client: srv.Client()}
	r := g.Lookup(ctx(), lookup.Query{Address: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", Chain: "btc"})
	if r.Status != lookup.StatusUnsupported || *last != nil {
		t.Fatalf("status %s, request sent: %v", r.Status, *last != nil)
	}
}

func TestGoPlusErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   lookup.Status
	}{
		{200, `{"code":2004,"message":"bad address"}`, lookup.StatusError},
		{429, ``, lookup.StatusQuotaExceeded},
		// What GoPlus actually sends when rate-limited: HTTP 200, code 4029.
		{200, `{"code":4029,"message":"too many requests"}`, lookup.StatusQuotaExceeded},
		{500, `oops`, lookup.StatusError},
		{200, `not json`, lookup.StatusError},
	} {
		srv, _ := serve(t, tc.status, tc.body)
		g := &GoPlus{BaseURL: srv.URL, Client: srv.Client()}
		if r := g.Lookup(ctx(), lookup.Query{Address: tronUSDT, Chain: "tron"}); r.Status != tc.want {
			t.Errorf("%d %s: status %s, want %s", tc.status, tc.body, r.Status, tc.want)
		}
	}
}

func TestChainalysis(t *testing.T) {
	c := &Chainalysis{}
	if r := c.Lookup(ctx(), lookup.Query{Address: tronUSDT}); r.Status != lookup.StatusNotConfigured {
		t.Fatalf("without a key: %s", r.Status)
	}

	srv, last := serve(t, 200, `{"identifications":[{"category":"sanctions","name":"SANCTIONS: OFAC SDN Example","description":"desc","url":"https://example.test/sdn"}]}`)
	c = &Chainalysis{BaseURL: srv.URL, APIKey: "k", Client: srv.Client()}
	r := c.Lookup(ctx(), lookup.Query{Address: tronUSDT})
	if r.Status != lookup.StatusFlagged || len(r.Findings) != 1 || r.Findings[0].Label != "SANCTIONS: OFAC SDN Example" {
		t.Fatalf("%+v", r)
	}
	if (*last).Header.Get("X-API-Key") != "k" || (*last).URL.Path != "/api/v1/address/"+tronUSDT {
		t.Errorf("request %s %v", (*last).URL, (*last).Header)
	}

	srv, _ = serve(t, 200, `{"identifications":[]}`)
	c = &Chainalysis{BaseURL: srv.URL, APIKey: "k", Client: srv.Client()}
	r = c.Lookup(ctx(), lookup.Query{Address: tronUSDT})
	if r.Status != lookup.StatusNoRecord || !strings.Contains(r.Summary, "不代表沒有詐騙") {
		t.Fatalf("%+v", r)
	}

	srv, _ = serve(t, 403, `{}`)
	c = &Chainalysis{BaseURL: srv.URL, APIKey: "bad", Client: srv.Client()}
	if r := c.Lookup(ctx(), lookup.Query{Address: tronUSDT}); r.Status != lookup.StatusError || !strings.Contains(r.Summary, "API key") {
		t.Fatalf("%+v", r)
	}
}

func TestChainabuseReports(t *testing.T) {
	srv, last := serve(t, 200, `{"count":4,"reports":[
		{"id":"1","createdAt":"2026-03-01T00:00:00Z","trusted":false,"checked":true,"scamCategory":"PHISHING","addresses":[]},
		{"id":"2","createdAt":"2026-05-09T00:00:00Z","trusted":false,"checked":false,"scamCategory":"PHISHING","addresses":[]},
		{"id":"3","createdAt":"2026-04-01T00:00:00Z","trusted":true,"checked":false,"scamCategory":"SOMETHING_NEW","addresses":[]}]}`)
	c := &Chainabuse{BaseURL: srv.URL, APIKey: "key", Client: srv.Client(), Now: time.Now}
	r := c.Lookup(ctx(), lookup.Query{Address: tronUSDT, Chain: "tron"})
	if r.Status != lookup.StatusFlagged {
		t.Fatalf("%+v", r)
	}
	if user, pass, ok := (*last).BasicAuth(); !ok || user != "key" || pass != "" {
		t.Errorf("basic auth %q %q %v", user, pass, ok)
	}
	if got := (*last).URL.Query().Get("address"); got != tronUSDT {
		t.Errorf("address %q", got)
	}
	for _, want := range []string{"4 筆", "2026-05-09", "最近 3 筆"} {
		if !strings.Contains(r.Summary, want) {
			t.Errorf("summary %q lacks %q", r.Summary, want)
		}
	}
	got := []string{}
	for _, f := range r.Findings {
		got = append(got, f.Label+":"+f.Detail)
	}
	want := "釣魚:2 筆,SOMETHING NEW:1 筆,經過驗證或可信回報者提交:2 筆"
	if strings.Join(got, ",") != want {
		t.Errorf("findings %v, want %s", got, want)
	}
	if !strings.HasPrefix(r.Link, "https://www.chainabuse.com/address/") {
		t.Errorf("link %q", r.Link)
	}
}

func TestChainabuseNoKeyStillLinksToTheWebsite(t *testing.T) {
	c := NewChainabuse("", nil)
	r := c.Lookup(ctx(), lookup.Query{Address: tronUSDT})
	if r.Status != lookup.StatusNotConfigured || r.Link == "" {
		t.Fatalf("%+v", r)
	}
}

func TestChainabuseNoReports(t *testing.T) {
	srv, _ := serve(t, 200, `{"count":0,"reports":[]}`)
	c := &Chainabuse{BaseURL: srv.URL, APIKey: "key", Client: srv.Client(), Now: time.Now}
	r := c.Lookup(ctx(), lookup.Query{Address: tronUSDT})
	if r.Status != lookup.StatusNoRecord || !strings.Contains(r.Summary, "不代表安全") {
		t.Fatalf("%+v", r)
	}
}

func TestChainabuseBacksOffAfterRateLimit(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c := &Chainabuse{BaseURL: srv.URL, APIKey: "key", Client: srv.Client(), Now: func() time.Time { return now }}
	for i := 0; i < 3; i++ {
		if r := c.Lookup(ctx(), lookup.Query{Address: tronUSDT}); r.Status != lookup.StatusQuotaExceeded || r.Link == "" {
			t.Fatalf("call %d: %+v", i, r)
		}
	}
	if calls != 1 {
		t.Fatalf("%d calls to the API, want 1: after a 429 it must stop calling", calls)
	}
	now = now.Add(61 * time.Minute)
	c.Lookup(ctx(), lookup.Query{Address: tronUSDT})
	if calls != 2 {
		t.Fatalf("%d calls, want 2 once the back-off is over", calls)
	}
}
