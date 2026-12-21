package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
)

type stubLooker struct {
	resp  lookup.Response
	err   error
	calls int
}

func (s *stubLooker) Lookup(_ context.Context, input, _ string) (lookup.Response, error) {
	s.calls++
	r := s.resp
	r.Address = input
	return r, s.err
}

func newTestServer(t *testing.T, l Looker, perMinute int) *httptest.Server {
	t.Helper()
	h := New(l, Config{Version: "abc123", LookupsPerMinute: perMinute}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, srv *httptest.Server, body string) (*http.Response, map[string]any) {
	t.Helper()
	res, err := http.Post(srv.URL+"/api/lookup", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res, out
}

func TestLookup(t *testing.T) {
	l := &stubLooker{resp: lookup.Response{Chain: "tron", Results: []lookup.Result{{Provider: "goplus", Status: lookup.StatusNoRecord}}}}
	srv := newTestServer(t, l, 10)
	res, out := post(t, srv, `{"address":"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"}`)
	if res.StatusCode != 200 || out["chain"] != "tron" || out["address"] != "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" {
		t.Fatalf("%d %v", res.StatusCode, out)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("lookups must not be cached by browsers or proxies")
	}
}

func TestBadRequests(t *testing.T) {
	l := &stubLooker{err: lookup.ErrEmpty}
	srv := newTestServer(t, l, 100)
	for _, body := range []string{`{"address":""}`, `not json`, `{"address":"x","extra":1}`, `{"address":"` + strings.Repeat("a", 5000) + `"}`} {
		res, out := post(t, srv, body)
		if res.StatusCode != 400 || out["error"] == "" {
			t.Errorf("%.40s: %d %v", body, res.StatusCode, out)
		}
	}
}

func TestInternalErrorsDoNotLeakDetails(t *testing.T) {
	srv := newTestServer(t, &stubLooker{err: errors.New("wasm: secret detail")}, 10)
	res, out := post(t, srv, `{"address":"x"}`)
	if res.StatusCode != 500 || strings.Contains(out["error"].(string), "secret") {
		t.Fatalf("%d %v", res.StatusCode, out)
	}
}

func TestRateLimit(t *testing.T) {
	l := &stubLooker{}
	srv := newTestServer(t, l, 2)
	for i := 0; i < 2; i++ {
		if res, _ := post(t, srv, `{"address":"x"}`); res.StatusCode != 200 {
			t.Fatalf("request %d: %d", i, res.StatusCode)
		}
	}
	res, out := post(t, srv, `{"address":"x"}`)
	if res.StatusCode != 429 || res.Header.Get("Retry-After") == "" || out["error"] == "" {
		t.Fatalf("%d %v", res.StatusCode, out)
	}
	if l.calls != 2 {
		t.Errorf("a limited request reached the lookup: %d calls", l.calls)
	}
}

func TestLimiterWindow(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := newLimiter(1, time.Minute, func() time.Time { return now })
	if !l.allow("a") || l.allow("a") || !l.allow("b") {
		t.Fatal("first request per key allowed, second refused")
	}
	now = now.Add(time.Minute)
	if !l.allow("a") {
		t.Fatal("new window refused")
	}
}

func TestClientIPUsesTheRightmostForwardedEntry(t *testing.T) {
	r := httptest.NewRequest("POST", "/", nil)
	r.RemoteAddr = "10.0.0.1:5555"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.9")
	if got := clientIP(r, "X-Forwarded-For"); got != "203.0.113.9" {
		t.Errorf("got %s: the leftmost entry can be forged by the client", got)
	}
	if got := clientIP(r, ""); got != "10.0.0.1" {
		t.Errorf("without a header: %s", got)
	}
}

func TestPageHealthVersionAndHeaders(t *testing.T) {
	srv := newTestServer(t, &stubLooker{}, 10)
	for path, want := range map[string]string{
		"/":          "Address Lens",
		"/app.js":    "textContent",
		"/style.css": "--danger",
		"/healthz":   "ok",
		"/version":   "abc123",
	} {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || !strings.Contains(string(body), want) {
			t.Errorf("%s: %d, body lacks %q", path, res.StatusCode, want)
		}
		csp := res.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: CSP %q", path, csp)
		}
		if res.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: no nosniff", path)
		}
	}
}

// The page must never call an address "safe". "No record" is not a clean bill of health.
func TestPageNeverSaysSafe(t *testing.T) {
	srv := newTestServer(t, &stubLooker{}, 10)
	for _, path := range []string{"/", "/app.js"} {
		res, _ := http.Get(srv.URL + path)
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		text := strings.ReplaceAll(string(body), "不代表安全", "")
		for _, word := range []string{"安全", "safe", "clean"} {
			if strings.Contains(strings.ToLower(text), word) {
				t.Errorf("%s says %q", path, word)
			}
		}
	}
}

func TestLookupRefusesOtherMethodsWith405(t *testing.T) {
	// Found by address-lens-e2e: GET /api/lookup fell through to the static file handler and
	// answered 404, as if the endpoint did not exist.
	l := &stubLooker{}
	srv := newTestServer(t, l, 100)
	for _, method := range []string{"GET", "HEAD", "PUT", "DELETE", "PATCH"} {
		req, _ := http.NewRequest(method, srv.URL+"/api/lookup", nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 405 || res.Header.Get("Allow") != "POST" {
			t.Errorf("%s: %d, Allow %q", method, res.StatusCode, res.Header.Get("Allow"))
		}
	}
	if l.calls != 0 {
		t.Errorf("a refused method reached the lookup: %d calls", l.calls)
	}
}

func TestStaticFilesAndUnknownPaths(t *testing.T) {
	srv := newTestServer(t, &stubLooker{}, 10)
	for path, want := range map[string]int{"/": 200, "/app.js": 200, "/style.css": 200, "/index.html": 301, "/nope": 404, "/api/nope": 404} {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		// The client follows redirects, so /index.html ends at / with 200.
		if path == "/index.html" {
			want = 200
		}
		if res.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, res.StatusCode, want)
		}
	}
}
