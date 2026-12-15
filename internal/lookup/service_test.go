package lookup

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	onchainqa "github.com/Jest-Test-Team/onchain-qa/go"
)

// fake is a provider that returns a fixed status and counts its calls.
type fake struct {
	id     string
	status Status
	delay  time.Duration
	calls  atomic.Int32
	last   atomic.Pointer[Query]
}

func (f *fake) Info() Info {
	return Info{ID: f.id, Name: f.id, Checks: "checks", CacheFor: time.Hour}
}

func (f *fake) Lookup(ctx context.Context, q Query) Result {
	f.calls.Add(1)
	f.last.Store(&q)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return Result{Status: StatusError, Summary: "cancelled"}
		}
	}
	return Result{Status: f.status, Summary: "s"}
}

func newService(t *testing.T, providers ...Provider) *Service {
	t.Helper()
	ctx := context.Background()
	qa, err := onchainqa.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qa.Close(ctx) })
	return NewService(qa, providers, 2*time.Second)
}

func TestInvalidAddressesAreNeverSentToProviders(t *testing.T) {
	p := &fake{id: "p", status: StatusNoRecord}
	svc := newService(t, p)
	for _, in := range []string{
		"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u",         // TRON typo
		"0xDAC17F958D2ee523a2206206994597C13D831ec7", // EVM checksum broken
		"hello",
	} {
		resp, err := svc.Lookup(context.Background(), in, "")
		if err != nil {
			t.Fatal(err)
		}
		if resp.Message == "" || len(resp.Results) != 0 {
			t.Errorf("%s: message %q, %d results", in, resp.Message, len(resp.Results))
		}
	}
	if n := p.calls.Load(); n != 0 {
		t.Fatalf("provider called %d times for invalid addresses", n)
	}
}

func TestTypoMessageNamesTheChainAndTheReason(t *testing.T) {
	svc := newService(t)
	resp, _ := svc.Lookup(context.Background(), "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u", "")
	for _, want := range []string{"TRON", "檢查碼", "沒有送出查詢"} {
		if !strings.Contains(resp.Message, want) {
			t.Errorf("message %q lacks %q", resp.Message, want)
		}
	}
}

func TestValidAddressGoesToEveryProviderInOrder(t *testing.T) {
	a := &fake{id: "a", status: StatusFlagged}
	b := &fake{id: "b", status: StatusNoRecord}
	svc := newService(t, a, b)
	resp, err := svc.Lookup(context.Background(), "  TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Trimmed || resp.Address != "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" || resp.Chain != "tron" {
		t.Fatalf("%+v", resp)
	}
	if len(resp.Results) != 2 || resp.Results[0].Provider != "a" || resp.Results[1].Provider != "b" {
		t.Fatalf("results %+v", resp.Results)
	}
	if resp.Networks != nil || resp.Network != "" {
		t.Errorf("a TRON lookup has no EVM network: %+v", resp)
	}
}

// result is a provider that returns a fixed Result.
type result struct {
	id string
	r  Result
}

func (p *result) Info() Info                           { return Info{ID: p.id, Name: p.id, CacheFor: time.Hour} }
func (p *result) Lookup(context.Context, Query) Result { return p.r }

func TestResultsWithSomethingToSayComeFirst(t *testing.T) {
	svc := newService(t,
		&result{"unsupported", Result{Status: StatusUnsupported}},
		&result{"not-configured", Result{Status: StatusNotConfigured}},
		&result{"error", Result{Status: StatusError}},
		&result{"no-record-caveat", Result{Status: StatusNoRecord, Caveat: "low coverage"}},
		&result{"no-record", Result{Status: StatusNoRecord}},
		&result{"quota", Result{Status: StatusQuotaExceeded}},
		&result{"flagged", Result{Status: StatusFlagged}},
	)
	resp, err := svc.Lookup(context.Background(), "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range resp.Results {
		got = append(got, r.Provider)
	}
	// Equal ranks keep the configured order: error before quota, unsupported before not-configured.
	want := "flagged,no-record,no-record-caveat,error,quota,unsupported,not-configured"
	if strings.Join(got, ",") != want {
		t.Fatalf("order %s\nwant  %s", strings.Join(got, ","), want)
	}
}

func TestAgree(t *testing.T) {
	r := func(name string, s Status, caveat string) Result {
		return Result{Name: name, Status: s, Caveat: caveat}
	}
	for _, tc := range []struct {
		results []Result
		level   string
		says    []string
	}{
		{[]Result{r("OFAC", StatusFlagged, ""), r("GoPlus", StatusNoRecord, "low"), r("Chainabuse", StatusNotConfigured, "")},
			ConsensusDisagree, []string{"OFAC 有風險紀錄", "GoPlus 沒有紀錄", "查的範圍不同", "GoPlus 在這條鏈上的覆蓋率"}},
		{[]Result{r("A", StatusFlagged, ""), r("B", StatusFlagged, ""), r("C", StatusError, "")},
			ConsensusAllFlagged, []string{"2 個"}},
		{[]Result{r("A", StatusNoRecord, ""), r("B", StatusNoRecord, "")},
			ConsensusNoneFlagged, []string{"2 個", "不代表安全"}},
		{[]Result{r("A", StatusNoRecord, ""), r("B", StatusUnsupported, "")},
			ConsensusSingle, []string{"只有 A"}},
		{[]Result{r("A", StatusError, ""), r("B", StatusQuotaExceeded, "")},
			ConsensusNone, []string{"無法比較"}},
	} {
		c := Agree(tc.results)
		if c.Level != tc.level {
			t.Errorf("%+v: level %s, want %s", tc.results, c.Level, tc.level)
		}
		for _, s := range tc.says {
			if !strings.Contains(c.Message, s) {
				t.Errorf("%s: message %q lacks %q", tc.level, c.Message, s)
			}
		}
	}
}

func TestEveryQueriedLookupHasAConsensus(t *testing.T) {
	svc := newService(t, &fake{id: "a", status: StatusNoRecord})
	resp, _ := svc.Lookup(context.Background(), "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "")
	if resp.Consensus == nil || resp.Consensus.Level != ConsensusSingle {
		t.Fatalf("%+v", resp.Consensus)
	}
	resp, _ = svc.Lookup(context.Background(), "hello", "")
	if resp.Consensus != nil {
		t.Fatalf("no providers were asked, so there is nothing to compare: %+v", resp.Consensus)
	}
}

func TestEVMDefaultsToEthereumAndAcceptsANetwork(t *testing.T) {
	p := &fake{id: "p", status: StatusNoRecord}
	svc := newService(t, p)
	resp, _ := svc.Lookup(context.Background(), "0xdAC17F958D2ee523a2206206994597C13D831ec7", "")
	if resp.Network != "ethereum" || len(resp.Networks) == 0 || p.last.Load().Network != "ethereum" {
		t.Fatalf("%+v", resp)
	}
	resp, _ = svc.Lookup(context.Background(), "0xdAC17F958D2ee523a2206206994597C13D831ec7", "polygon")
	if resp.Network != "polygon" || p.last.Load().Network != "polygon" {
		t.Fatalf("%+v", resp)
	}
	if _, err := svc.Lookup(context.Background(), "0xdAC17F958D2ee523a2206206994597C13D831ec7", "doge"); !errors.Is(err, ErrBadNetwork) {
		t.Fatalf("err %v", err)
	}
}

func TestInputErrors(t *testing.T) {
	svc := newService(t)
	if _, err := svc.Lookup(context.Background(), "   ", ""); !errors.Is(err, ErrEmpty) {
		t.Errorf("blank: %v", err)
	}
	if _, err := svc.Lookup(context.Background(), strings.Repeat("a", MaxAddressLength+1), ""); !errors.Is(err, ErrTooLong) {
		t.Errorf("long: %v", err)
	}
}

func TestOneSlowProviderDoesNotHoldUpOrHideTheOthers(t *testing.T) {
	fast := &fake{id: "fast", status: StatusNoRecord}
	slow := &fake{id: "slow", status: StatusNoRecord, delay: time.Minute}
	svc := newService(t, fast, slow)
	svc.timeout = 100 * time.Millisecond
	start := time.Now()
	resp, _ := svc.Lookup(context.Background(), "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "")
	if time.Since(start) > 2*time.Second {
		t.Fatalf("lookup took %s", time.Since(start))
	}
	if resp.Results[0].Status != StatusNoRecord {
		t.Errorf("fast provider: %+v", resp.Results[0])
	}
	if resp.Results[1].Status != StatusError || !strings.Contains(resp.Results[1].Summary, "逾時") {
		t.Errorf("slow provider: %+v", resp.Results[1])
	}
}

func TestAnswersAreCachedButFailuresAreNot(t *testing.T) {
	ok := &fake{id: "ok", status: StatusNoRecord}
	bad := &fake{id: "bad", status: StatusError}
	quota := &fake{id: "quota", status: StatusQuotaExceeded}
	svc := newService(t, ok, bad, quota)
	addr := "0xdAC17F958D2ee523a2206206994597C13D831ec7"

	first, _ := svc.Lookup(context.Background(), addr, "")
	// The same account in lower case hits the same cache entry.
	second, _ := svc.Lookup(context.Background(), strings.ToLower(addr), "")
	if ok.calls.Load() != 1 || bad.calls.Load() != 2 || quota.calls.Load() != 2 {
		t.Fatalf("calls ok=%d bad=%d quota=%d", ok.calls.Load(), bad.calls.Load(), quota.calls.Load())
	}
	if first.Results[0].Cached || !second.Results[0].Cached || second.Results[1].Cached {
		t.Errorf("cached flags: first %v, second %v/%v", first.Results[0].Cached, second.Results[0].Cached, second.Results[1].Cached)
	}
	// A different network is a different question.
	svc.Lookup(context.Background(), addr, "bsc")
	if ok.calls.Load() != 2 {
		t.Errorf("calls %d after switching network", ok.calls.Load())
	}
}

func TestCacheExpiresAndEvicts(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := newCache(2, func() time.Time { return now })
	c.put("a", Result{Summary: "a"}, time.Minute)
	if _, ok := c.get("a"); !ok {
		t.Fatal("fresh entry missing")
	}
	now = now.Add(time.Minute)
	if _, ok := c.get("a"); ok {
		t.Fatal("expired entry returned")
	}
	c.put("x", Result{}, time.Hour)
	c.put("y", Result{}, time.Hour)
	c.get("x") // x is now the most recent
	c.put("z", Result{}, time.Hour)
	if _, ok := c.get("y"); ok {
		t.Error("least recently used entry kept")
	}
	if _, ok := c.get("x"); !ok {
		t.Error("recently used entry evicted")
	}
}
