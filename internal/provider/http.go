// Package provider implements the screening services address-lens queries.
//
// Every provider turns its API's answer into a lookup.Result and reports failures (timeouts,
// rejected keys, used-up quotas) as a Result too, so one failing provider never hides the others.
package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxBody bounds how much of a provider's response is read.
const maxBody = 1 << 20

// NewHTTPClient returns the client providers share. Each lookup's context carries its own
// deadline; this timeout is only a backstop.
func NewHTTPClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second}
}

// do sends req and decodes a 200 response into out. It returns the status code, so callers can
// tell a rejected key or a rate limit apart from other failures.
func do(client *http.Client, req *http.Request, out any) (int, error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "address-lens")
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return res.StatusCode, err
	}
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return res.StatusCode, fmt.Errorf("unexpected response: %w", err)
	}
	return res.StatusCode, nil
}

// text renders a JSON value that may be a string or a number as a string.
func text(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%f", t), "0"), ".")
	default:
		return fmt.Sprint(t)
	}
}
