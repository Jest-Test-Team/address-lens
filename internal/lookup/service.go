package lookup

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	onchainqa "github.com/Jest-Test-Team/onchain-qa/go"
)

// MaxAddressLength bounds the input. The longest supported address (Bitcoin Taproot) has 62
// characters; anything far longer is not an address.
const MaxAddressLength = 200

var (
	ErrEmpty      = errors.New("請輸入一個地址")
	ErrTooLong    = fmt.Errorf("地址太長：最多 %d 個字元", MaxAddressLength)
	ErrBadNetwork = errors.New("不支援的 EVM 網路")
)

// Detector says which chain an address belongs to. *onchainqa.QA implements it.
type Detector interface {
	DetectChain(ctx context.Context, address string) (onchainqa.Detection, error)
}

// Response is everything a lookup produced.
type Response struct {
	// Address is what was looked up: the input with surrounding whitespace removed.
	Address string `json:"address"`
	// Trimmed is true when whitespace was removed from the input.
	Trimmed   bool                `json:"trimmed"`
	Detection onchainqa.Detection `json:"detection"`
	Chain     string              `json:"chain,omitempty"`
	Network   string              `json:"network,omitempty"`
	// Networks lists the EVM networks the user can switch to; only set for EVM addresses.
	Networks []Network `json:"networks,omitempty"`
	// Message explains why no provider was queried; empty when they were.
	Message string `json:"message,omitempty"`
	// Consensus says whether the sources that answered agree. Set whenever providers were queried.
	Consensus *Consensus `json:"consensus,omitempty"`
	Results   []Result   `json:"results"`
}

// Service runs lookups.
type Service struct {
	detector  Detector
	providers []Provider
	cache     *cache
	timeout   time.Duration
	now       func() time.Time
}

// NewService returns a service that queries providers in the given order, giving each one
// timeout to answer.
func NewService(d Detector, providers []Provider, timeout time.Duration) *Service {
	return &Service{
		detector:  d,
		providers: providers,
		cache:     newCache(5000, time.Now),
		timeout:   timeout,
		now:       time.Now,
	}
}

// Lookup detects the address's chain and, if it is a valid address, asks every provider about it
// at once. network picks the EVM network and is ignored for other chains; empty means the default.
func (s *Service) Lookup(ctx context.Context, input, network string) (Response, error) {
	address := strings.TrimSpace(input)
	if address == "" {
		return Response{}, ErrEmpty
	}
	if len(address) > MaxAddressLength {
		return Response{}, ErrTooLong
	}
	if network != "" && !IsNetwork(network) {
		return Response{}, ErrBadNetwork
	}
	det, err := s.detector.DetectChain(ctx, address)
	if err != nil {
		return Response{}, fmt.Errorf("detect chain: %w", err)
	}
	resp := Response{Address: address, Trimmed: address != input, Detection: det, Results: []Result{}}

	// An address that is valid on no chain is not sent anywhere: an invalid address must not
	// come back with a risk score, and every query spends the providers' quotas.
	if len(det.Matches) == 0 {
		resp.Message = invalidMessage(det)
		return resp, nil
	}

	q := Query{Address: address, Chain: det.Matches[0].Chain}
	if q.Chain == onchainqa.ChainEVM {
		q.Network = network
		if q.Network == "" {
			q.Network = Networks[0].ID
		}
		resp.Networks = Networks
	}
	resp.Chain, resp.Network = q.Chain, q.Network
	resp.Results = s.ask(ctx, q)
	resp.Consensus = Agree(resp.Results)
	return resp, nil
}

// Agree compares the definite answers in results.
func Agree(results []Result) *Consensus {
	var flagged, none, weak []string
	for _, r := range results {
		switch r.Status {
		case StatusFlagged:
			flagged = append(flagged, r.Name)
		case StatusNoRecord:
			none = append(none, r.Name)
			if r.Caveat != "" {
				weak = append(weak, r.Name)
			}
		}
	}
	join := func(names []string) string { return strings.Join(names, "、") }
	switch answered := len(flagged) + len(none); {
	case answered == 0:
		return &Consensus{Level: ConsensusNone, Message: "沒有任何來源給出結果，無法比較。"}
	case answered == 1:
		return &Consensus{Level: ConsensusSingle, Message: "只有 " + join(append(flagged, none...)) + " 給出結果，沒有其他來源可以比對。"}
	case len(flagged) > 0 && len(none) > 0:
		msg := fmt.Sprintf("來源的結果不一致：%s 有風險紀錄，%s 沒有紀錄。各來源查的範圍不同（見卡片上的「查什麼」），結果不同不一定互相矛盾，但值得到各來源的網站深入查證。", join(flagged), join(none))
		if len(weak) > 0 {
			msg += join(weak) + " 在這條鏈上的覆蓋率實測很低，它的「沒有紀錄」參考價值有限。"
		}
		return &Consensus{Level: ConsensusDisagree, Message: msg}
	case len(none) == 0:
		return &Consensus{Level: ConsensusAllFlagged, Message: fmt.Sprintf("%d 個有回答的來源都有風險紀錄。", answered)}
	default:
		return &Consensus{Level: ConsensusNoneFlagged, Message: fmt.Sprintf("%d 個有回答的來源都沒有紀錄。這不代表安全，只代表這些來源都沒有它的資料。", answered)}
	}
}

// ask queries every provider concurrently and returns the answers ordered by Rank.
func (s *Service) ask(ctx context.Context, q Query) []Result {
	out := make([]Result, len(s.providers))
	var wg sync.WaitGroup
	for i, p := range s.providers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = s.askOne(ctx, p, q)
		}()
	}
	wg.Wait()
	// Stable, so providers with the same rank keep their configured order.
	sort.SliceStable(out, func(i, j int) bool { return Rank(out[i]) < Rank(out[j]) })
	return out
}

// Rank orders answers by how much they tell the reader: a risk record first, then a "no record"
// from a source that covers the chain, then one carrying a caveat, then failures, and last the
// sources that did not check at all.
func Rank(r Result) int {
	switch r.Status {
	case StatusFlagged:
		return 0
	case StatusNoRecord:
		if r.Caveat != "" {
			return 2
		}
		return 1
	case StatusError, StatusQuotaExceeded:
		return 3
	default: // unsupported, not configured
		return 4
	}
}

func (s *Service) askOne(ctx context.Context, p Provider, q Query) Result {
	info := p.Info()
	key := cacheKey(info.ID, q)
	if r, ok := s.cache.get(key); ok {
		r.Cached = true
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	r := p.Lookup(ctx, q)
	if ctx.Err() == context.DeadlineExceeded && r.Status == StatusError {
		r.Summary = "查詢逾時：這家服務沒有及時回應"
	}
	r.Provider, r.Name, r.Checks = info.ID, info.Name, info.Checks
	r.CheckedAt = s.now().UTC()
	r.Cached = false
	// Only real answers are cached. A failure or a used-up quota is retried on the next lookup.
	switch r.Status {
	case StatusFlagged, StatusNoRecord, StatusUnsupported:
		s.cache.put(key, r, info.CacheFor)
	}
	return r
}

func cacheKey(provider string, q Query) string {
	addr := q.Address
	if q.Chain == onchainqa.ChainEVM {
		// The same EVM account in checksum case and in lower case.
		addr = strings.ToLower(addr)
	}
	return provider + "|" + q.Chain + "|" + q.Network + "|" + addr
}

// ChainNames are the chains' display names.
var ChainNames = map[string]string{
	onchainqa.ChainTron: "TRON",
	onchainqa.ChainEVM:  "EVM",
	onchainqa.ChainBTC:  "比特幣",
	onchainqa.ChainSol:  "Solana",
}

var reasonText = map[string]string{
	"empty":         "地址是空的",
	"whitespace":    "前後有空白",
	"not_base58":    "含有地址不會用到的字元（例如 0、O、I、l）",
	"not_hex":       "含有 0-9、a-f 以外的字元",
	"not_bech32":    "含有 bech32 地址不會用到的字元",
	"mixed_case":    "大小寫混用，bech32 地址不允許這樣",
	"bad_length":    "長度不對",
	"wrong_prefix":  "開頭不對，不是這條鏈主網的地址",
	"wrong_network": "這是測試網的地址，不是主網",
	"wrong_variant": "Taproot 地址用了錯誤的編碼方式",
	"bad_checksum":  "檢查碼對不上，很可能打錯字了",
}

func invalidMessage(d onchainqa.Detection) string {
	if d.Likely == nil {
		return "這不像任何支援的鏈（TRON、EVM、比特幣、Solana）的地址。沒有送出查詢。"
	}
	reason := reasonText[d.Likely.Reason]
	if reason == "" {
		reason = d.Likely.Message
	}
	return fmt.Sprintf("看起來像 %s 地址，但%s。沒有送出查詢：無效的地址不應該得到風險結果。",
		ChainNames[d.Likely.Chain], reason)
}
