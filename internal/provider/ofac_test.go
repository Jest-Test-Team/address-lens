package provider

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
)

func sample(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/sdn_sample.xml")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseSDN(t *testing.T) {
	index, published, err := ParseSDN(strings.NewReader(string(sample(t))))
	if err != nil {
		t.Fatal(err)
	}
	if published != "2026-12-15" {
		t.Errorf("published %q", published)
	}
	if len(index) != 3 {
		t.Fatalf("%d addresses, want 3 (a registration number is not an address)", len(index))
	}
	p := index["TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81"]
	if len(p) != 1 || p[0].Name != "EXAMPLE EXCHANGE LTD" || p[0].UID != "1001" || p[0].Currency != "TRX" ||
		strings.Join(p[0].Programs, ",") != "CYBER2,SDGT" {
		t.Errorf("%+v", p)
	}
	if p := index["bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"]; len(p) != 1 || p[0].Name != "DOE, Jane" {
		t.Errorf("individual: %+v", p)
	}
}

func loaded(t *testing.T) *OFAC {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(sample(t))
	}))
	t.Cleanup(srv.Close)
	o := &OFAC{URL: srv.URL, Client: srv.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now}
	if err := o.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestOFACMatches(t *testing.T) {
	o := loaded(t)
	for _, tc := range []struct {
		addr string
		want lookup.Status
	}{
		{"TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81", lookup.StatusFlagged},
		// Base58 is case-sensitive: this is a different (invalid) string, not the same address.
		{"tniq9axbp9ejuqhdhrwrfvaa8u3guqzh81", lookup.StatusNoRecord},
		// EVM hex is not: the list's checksum form and lower case are the same account.
		{"0x16af29b7efbf019ef30aae9023a5140c012374a5", lookup.StatusFlagged},
		// Nor is bech32: upper case is the same address.
		{"BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ", lookup.StatusFlagged},
		{"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", lookup.StatusNoRecord},
	} {
		r := o.Lookup(context.Background(), lookup.Query{Address: tc.addr})
		if r.Status != tc.want {
			t.Errorf("%s: %s, want %s", tc.addr, r.Status, tc.want)
		}
	}
}

func TestOFACResultText(t *testing.T) {
	o := loaded(t)
	r := o.Lookup(context.Background(), lookup.Query{Address: "TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81"})
	if !strings.Contains(r.Summary, "2026-12-15") || r.Link != "https://sanctionssearch.ofac.treas.gov/Details.aspx?id=1001" {
		t.Errorf("%+v", r)
	}
	if len(r.Findings) != 1 || r.Findings[0].Label != "EXAMPLE EXCHANGE LTD" || !strings.Contains(r.Findings[0].Detail, "CYBER2、SDGT") {
		t.Errorf("findings %+v", r.Findings)
	}
	r = o.Lookup(context.Background(), lookup.Query{Address: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"})
	if !strings.Contains(r.Summary, "不代表沒有詐騙") {
		t.Errorf("a no-record summary must say what it does not cover: %q", r.Summary)
	}
}

func TestOFACBeforeTheListIsLoaded(t *testing.T) {
	o := NewOFAC(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r := o.Lookup(context.Background(), lookup.Query{Address: "TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81"})
	if r.Status != lookup.StatusError || !strings.Contains(r.Summary, "載入") {
		t.Fatalf("%+v: an unloaded list must never answer 'no record'", r)
	}
}

func TestOFACFailedRefreshKeepsTheList(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(sample(t))
	}))
	defer srv.Close()
	o := &OFAC{URL: srv.URL, Client: srv.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now}
	if err := o.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if err := o.Load(context.Background()); err == nil {
		t.Fatal("refresh against a failing server succeeded")
	}
	if r := o.Lookup(context.Background(), lookup.Query{Address: "TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81"}); r.Status != lookup.StatusFlagged {
		t.Fatalf("after a failed refresh: %s", r.Status)
	}
}

func TestOFACRejectsAListWithNoAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<sdnList><publshInformation><Publish_Date>12/15/2026</Publish_Date></publshInformation></sdnList>`))
	}))
	defer srv.Close()
	o := &OFAC{URL: srv.URL, Client: srv.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now}
	if err := o.Load(context.Background()); err == nil {
		t.Fatal("an empty list must not replace a good one")
	}
}

func TestOFACRetriesQuicklyUntilTheFirstLoad(t *testing.T) {
	// The list used to be retried only at the next 12-hour refresh: one failed download at startup
	// left the OFAC card saying "download failed" for half a day.
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) <= 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(sample(t))
	}))
	defer srv.Close()
	o := &OFAC{
		URL: srv.URL, Client: srv.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now,
		Refresh: time.Hour, RetryMin: 5 * time.Millisecond, RetryMax: 20 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o.Start(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for o.Lookup(ctx, lookup.Query{Address: "TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81"}).Status != lookup.StatusFlagged {
		if time.Now().After(deadline) {
			t.Fatalf("list not loaded after %d requests", requests.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := requests.Load(); n != 4 {
		t.Errorf("%d requests, want 3 failures and 1 success", n)
	}
}

func TestOFACWaitBetweenDownloads(t *testing.T) {
	o := &OFAC{Refresh: 12 * time.Hour, RetryMin: 30 * time.Second, RetryMax: 30 * time.Minute}
	for _, tc := range []struct {
		failures int
		want     time.Duration
	}{
		{0, 12 * time.Hour},   // loaded: next scheduled refresh
		{1, 30 * time.Second}, // failed: retry soon
		{2, time.Minute},      // and back off
		{3, 2 * time.Minute},
		{7, 30 * time.Minute},  // capped
		{60, 30 * time.Minute}, // no overflow after many failures
	} {
		if got := o.wait(tc.failures); got != tc.want {
			t.Errorf("after %d failures: %s, want %s", tc.failures, got, tc.want)
		}
	}
}
