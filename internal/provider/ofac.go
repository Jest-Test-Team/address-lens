package provider

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
)

// OFACListURL is the U.S. Treasury's Specially Designated Nationals list, in its plain XML form.
// Crypto addresses are entries of the form <id><idType>Digital Currency Address - TRX</idType>
// <idNumber>T…</idNumber></id>.
const OFACListURL = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML"

// OFAC checks addresses against the official OFAC SDN list, downloaded from the Treasury and
// matched locally: no key, no quota, and the looked-up address is not sent anywhere.
//
// The currency label on an entry does not name the chain: "USDT" entries are TRON, Ethereum and
// Bitcoin addresses. Matching is therefore on the address itself, case-insensitive for the
// formats that are (EVM hex, bech32) and exact for base58.
type OFAC struct {
	URL     string
	Client  *http.Client
	Refresh time.Duration
	// After a failed download, the next try comes after RetryMin, doubling up to RetryMax, rather
	// than at the next Refresh: before the first load, every lookup's OFAC card is an error.
	RetryMin time.Duration
	RetryMax time.Duration
	Log      *slog.Logger
	Now      func() time.Time

	mu        sync.RWMutex
	index     map[string][]SanctionedParty
	published string
	loadedAt  time.Time
	loadErr   error
}

// SanctionedParty is the list entry an address belongs to.
type SanctionedParty struct {
	// Address is the address as the list spells it.
	Address  string
	UID      string
	Name     string
	Type     string
	Programs []string
	Currency string
}

func NewOFAC(client *http.Client, log *slog.Logger) *OFAC {
	return &OFAC{
		URL: OFACListURL, Client: client, Log: log, Now: time.Now,
		Refresh: 12 * time.Hour, RetryMin: 30 * time.Second, RetryMax: 30 * time.Minute,
	}
}

func (o *OFAC) Info() lookup.Info {
	return lookup.Info{
		ID:       "ofac",
		Name:     "OFAC 制裁名單",
		Checks:   "是否在美國財政部 OFAC 的制裁名單（SDN）上。直接比對官方名單，地址不會外傳。只含美國的制裁，不含聯合國、歐盟。",
		CacheFor: 10 * time.Minute,
	}
}

// Start loads the list now and then every Refresh, until ctx ends. A failed download is retried
// with backoff (see wait); a failed refresh keeps the list already loaded meanwhile.
func (o *OFAC) Start(ctx context.Context) {
	go func() {
		failures := 0
		for {
			if err := o.Load(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				failures++
				o.Log.Error("ofac list", "err", err, "failures", failures, "retry_in", o.wait(failures).String())
			} else {
				failures = 0
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(o.wait(failures)):
			}
		}
	}()
}

// wait is how long to wait before the next download, given how many in a row have failed.
func (o *OFAC) wait(failures int) time.Duration {
	if failures == 0 {
		return o.Refresh
	}
	d := o.RetryMin
	for i := 1; i < failures && d < o.RetryMax; i++ {
		d *= 2
	}
	return min(d, o.RetryMax)
}

// Load downloads and indexes the list.
func (o *OFAC) Load(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "address-lens")
	res, err := o.Client.Do(req)
	if err != nil {
		o.setErr(err)
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		err := fmt.Errorf("download: HTTP %d", res.StatusCode)
		o.setErr(err)
		return err
	}
	index, published, err := ParseSDN(io.LimitReader(res.Body, 200<<20))
	if err == nil && len(index) == 0 {
		err = errors.New("the list has no digital currency addresses")
	}
	if err != nil {
		o.setErr(err)
		return err
	}
	o.mu.Lock()
	o.index, o.published, o.loadedAt, o.loadErr = index, published, o.Now(), nil
	o.mu.Unlock()
	o.Log.Info("ofac list loaded", "addresses", len(index), "published", published)
	return nil
}

func (o *OFAC) setErr(err error) {
	o.mu.Lock()
	o.loadErr = err
	o.mu.Unlock()
}

// ParseSDN reads SDN.XML and indexes every digital currency address by its normalized form.
// It also returns the list's publish date.
func ParseSDN(r io.Reader) (map[string][]SanctionedParty, string, error) {
	type id struct {
		Type   string `xml:"idType"`
		Number string `xml:"idNumber"`
	}
	type entry struct {
		UID       string   `xml:"uid"`
		FirstName string   `xml:"firstName"`
		LastName  string   `xml:"lastName"`
		Type      string   `xml:"sdnType"`
		Programs  []string `xml:"programList>program"`
		IDs       []id     `xml:"idList>id"`
	}
	const prefix = "Digital Currency Address - "
	index := map[string][]SanctionedParty{}
	published := ""
	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("parse: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "Publish_Date":
			var s string
			if err := dec.DecodeElement(&s, &start); err != nil {
				return nil, "", fmt.Errorf("parse: %w", err)
			}
			published = isoDate(strings.TrimSpace(s))
		case "sdnEntry":
			var e entry
			if err := dec.DecodeElement(&e, &start); err != nil {
				return nil, "", fmt.Errorf("parse: %w", err)
			}
			name := strings.TrimSpace(strings.TrimSpace(e.LastName) + ", " + strings.TrimSpace(e.FirstName))
			name = strings.TrimSuffix(name, ",")
			for _, i := range e.IDs {
				currency, ok := strings.CutPrefix(i.Type, prefix)
				addr := strings.TrimSpace(i.Number)
				if !ok || addr == "" {
					continue
				}
				key := normalize(addr)
				index[key] = append(index[key], SanctionedParty{
					Address: addr, UID: e.UID, Name: name, Type: e.Type, Programs: e.Programs, Currency: currency,
				})
			}
		}
	}
	return index, published, nil
}

// isoDate turns the list's MM/DD/YYYY into YYYY-MM-DD; other text is returned unchanged.
func isoDate(s string) string {
	if t, err := time.Parse("01/02/2006", s); err == nil {
		return t.Format("2006-01-02")
	}
	return s
}

// normalize maps an address to its comparison key: EVM hex and bech32 are case-insensitive,
// base58 (TRON, legacy Bitcoin, Solana) is not.
func normalize(addr string) string {
	lower := strings.ToLower(addr)
	if strings.HasPrefix(lower, "0x") || strings.HasPrefix(lower, "bc1") || strings.HasPrefix(lower, "tb1") {
		return lower
	}
	return addr
}

func (o *OFAC) Lookup(_ context.Context, q lookup.Query) lookup.Result {
	link := "https://sanctionssearch.ofac.treas.gov/"
	o.mu.RLock()
	index, published, loadErr := o.index, o.published, o.loadErr
	o.mu.RUnlock()
	if index == nil {
		summary := "OFAC 名單還在載入中，請稍後再試"
		if loadErr != nil {
			summary = "OFAC 名單下載失敗，暫時無法比對"
		}
		return lookup.Result{Status: lookup.StatusError, Summary: summary, Link: link}
	}
	dated := ""
	if published != "" {
		dated = "（名單日期 " + published + "）"
	}
	trust := &lookup.Trust{Level: lookup.TrustOfficial, Label: "官方資料", Reasons: []string{
		"比對的就是美國財政部發布的制裁名單本身，不是第三方整理的版本",
		"只涵蓋美國的制裁",
	}}
	parties := index[normalize(q.Address)]
	if len(parties) == 0 {
		return lookup.Result{
			Status:  lookup.StatusNoRecord,
			Summary: "不在 OFAC 制裁名單上" + dated + "。這只代表沒有被美國制裁，不代表沒有詐騙或其他風險。",
			Link:    link,
			Trust:   trust,
		}
	}
	findings := make([]lookup.Finding, 0, len(parties))
	for _, p := range parties {
		detail := fmt.Sprintf("制裁項目：%s；名單上標示的幣種：%s", strings.Join(p.Programs, "、"), p.Currency)
		findings = append(findings, lookup.Finding{Label: p.Name, Detail: detail})
	}
	return lookup.Result{
		Status:   lookup.StatusFlagged,
		Summary:  "這個地址在 OFAC 制裁名單上" + dated + "。與它往來可能違反美國制裁規定。",
		Findings: findings,
		Link:     "https://sanctionssearch.ofac.treas.gov/Details.aspx?id=" + parties[0].UID,
		Trust:    trust,
	}
}
