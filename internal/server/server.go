// Package server is address-lens's HTTP layer: the lookup API, the page, and the plumbing
// around them (rate limiting, security headers, health and version endpoints).
package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
)

//go:embed web
var webFS embed.FS

// Looker runs a lookup. *lookup.Service implements it.
type Looker interface {
	Lookup(ctx context.Context, input, network string) (lookup.Response, error)
}

// Config holds the server's settings.
type Config struct {
	Version string
	// ClientIPHeader names a header the hosting platform's edge sets to the client's address,
	// such as X-Forwarded-For on Render. The rightmost entry is used: earlier entries can be sent
	// by the client itself. Empty means use the TCP peer address.
	ClientIPHeader string
	// LookupsPerMinute is how many lookups one client may run per minute.
	LookupsPerMinute int
}

// New returns the server's handler.
func New(svc Looker, cfg Config, log *slog.Logger) http.Handler {
	limiter := newLimiter(cfg.LookupsPerMinute, time.Minute, time.Now)
	static, _ := fs.Sub(webFS, "web")

	mux := http.NewServeMux()
	// Each static file gets its own route instead of one "GET /" catch-all. A catch-all also
	// matched GET /api/lookup, which then answered 404 as if the endpoint did not exist, and it
	// can't coexist with the any-method route below.
	files := http.FileServerFS(static)
	mux.Handle("GET /{$}", files)
	_ = fs.WalkDir(static, ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			mux.Handle("GET /"+path, files)
		}
		return nil
	})
	mux.HandleFunc("/api/lookup", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "請用 POST 查詢")
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"version": cfg.Version})
	})
	mux.HandleFunc("POST /api/lookup", func(w http.ResponseWriter, r *http.Request) {
		if !limiter.allow(clientIP(r, cfg.ClientIPHeader)) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "查詢太頻繁了，請一分鐘後再試")
			return
		}
		var req struct {
			Address string `json:"address"`
			Network string `json:"network"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "請求格式不對")
			return
		}
		start := time.Now()
		resp, err := svc.Lookup(r.Context(), req.Address, req.Network)
		switch {
		case errors.Is(err, lookup.ErrEmpty), errors.Is(err, lookup.ErrTooLong), errors.Is(err, lookup.ErrBadNetwork):
			writeError(w, http.StatusBadRequest, err.Error())
			return
		case err != nil:
			log.Error("lookup failed", "err", err)
			writeError(w, http.StatusInternalServerError, "伺服器發生錯誤，請稍後再試")
			return
		}
		// Addresses are not logged: what people look up is their own business.
		attrs := []any{"chain", resp.Chain, "network", resp.Network, "ms", time.Since(start).Milliseconds()}
		for _, res := range resp.Results {
			attrs = append(attrs, res.Provider, string(res.Status))
		}
		log.Info("lookup", attrs...)
		writeJSON(w, http.StatusOK, resp)
	})
	return securityHeaders(mux)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// securityHeaders allows only same-origin scripts, styles and requests, and no framing.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

// clientIP is the address rate limits are keyed on.
func clientIP(r *http.Request, header string) string {
	if header != "" {
		if v := r.Header.Get(header); v != "" {
			parts := strings.Split(v, ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
