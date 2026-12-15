// Command benchmark measures how far GoPlus's answers can be relied on, per chain, with inputs
// whose right answers are known:
//
//   - known bad: addresses on the OFAC sanctions list. GoPlus has a "sanctioned" label, so on a
//     chain it covers it should flag every one.
//   - invalid: addresses that do not exist. On TRON they come from onchain-qa's generator (bad
//     checksum, wrong prefix, truncated, lowercased, …); on every chain, more are made by breaking
//     known-bad addresses. Each is confirmed invalid by onchain-qa before it is sent. GoPlus should
//     refuse them rather than answer as if they were real addresses.
//
// It writes internal/provider/benchmark.json, which the server embeds to rate GoPlus's answers.
// Rerun it to refresh:
//
//	go run ./cmd/benchmark                       # download the OFAC list
//	go run ./cmd/benchmark -list SDN.XML -sample 50
//
// Chainabuse is not benchmarked: a standard key allows about 10 calls a month. OFAC is the list
// itself, so there is nothing to measure it against.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	onchainqa "github.com/Jest-Test-Team/onchain-qa/go"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
	"github.com/Jest-Test-Team/address-lens/internal/provider"
)

func main() {
	list := flag.String("list", "", "a local SDN.XML; default: download it from the Treasury")
	sample := flag.Int("sample", 30, "known-bad addresses to check per chain")
	out := flag.String("out", "internal/provider/benchmark.json", "where to write the result")
	delay := flag.Duration("delay", 1500*time.Millisecond, "pause between GoPlus calls")
	flag.Parse()
	b := &bench{delay: *delay}
	if err := b.run(*list, *sample, *out); err != nil {
		fmt.Fprintln(os.Stderr, "benchmark:", err)
		os.Exit(1)
	}
}

type bench struct {
	qa    *onchainqa.QA
	gp    *provider.GoPlus
	delay time.Duration
}

func (b *bench) run(listPath string, sample int, outPath string) error {
	ctx := context.Background()
	index, published, err := loadList(listPath)
	if err != nil {
		return err
	}
	b.qa, err = onchainqa.New(ctx)
	if err != nil {
		return err
	}
	defer b.qa.Close(ctx) //nolint:errcheck
	b.gp = provider.NewGoPlus(provider.NewHTTPClient())

	// Group the listed addresses, as the list spells them, by the chain they are valid on. The
	// currency label is not used: "USDT" entries are TRON, Ethereum and Bitcoin addresses.
	byChain := map[string][]string{}
	for _, parties := range index {
		addr := parties[0].Address
		d, err := b.qa.DetectChain(ctx, addr)
		if err != nil {
			return err
		}
		if len(d.Matches) == 1 {
			byChain[d.Matches[0].Chain] = append(byChain[d.Matches[0].Chain], addr)
		}
	}

	result := provider.Benchmark{
		Measured:  time.Now().UTC().Format("2006-01-02"),
		Providers: map[string]map[string]provider.ChainBench{"goplus": {}},
	}
	fmt.Printf("%-5s %-22s %s\n", "chain", "known bad flagged", "invalid refused")
	for _, chain := range []string{onchainqa.ChainTron, onchainqa.ChainEVM, onchainqa.ChainSol} {
		known := spread(byChain[chain], sample)
		var c provider.ChainBench
		for _, a := range known {
			ans, ok := b.ask(ctx, chain, a)
			if !ok {
				continue
			}
			c.KnownBad.Checked++
			if ans.Code == 1 && len(ans.Findings()) > 0 {
				c.KnownBad.Flagged++
			}
		}
		invalid, err := b.invalidInputs(ctx, chain, known)
		if err != nil {
			return err
		}
		for _, a := range invalid {
			ans, ok := b.ask(ctx, chain, a)
			if !ok {
				continue
			}
			c.Invalid.Checked++
			if ans.Code != 1 {
				c.Invalid.Rejected++
			}
		}
		result.Providers["goplus"][chain] = c
		fmt.Printf("%-5s %3d / %-17d %3d / %d\n", chain, c.KnownBad.Flagged, c.KnownBad.Checked, c.Invalid.Rejected, c.Invalid.Checked)
	}
	result.Source = fmt.Sprintf("Known bad: up to %d addresses per chain from the OFAC SDN list published %s, spread evenly over the sorted list. "+
		"Invalid: onchain-qa address gen (TRON) and broken copies of the known-bad addresses, each confirmed invalid by onchain-qa.", sample, published)

	j, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, append(j, '\n'), 0o644)
}

// invalidInputs returns addresses that do not exist on chain, each confirmed invalid by onchain-qa.
func (b *bench) invalidInputs(ctx context.Context, chain string, known []string) ([]string, error) {
	var candidates []string
	if chain == onchainqa.ChainTron {
		cases, err := b.qa.GenerateInputs(ctx, 1)
		if err != nil {
			return nil, err
		}
		for _, c := range cases {
			switch c.Kind {
			case "bad_checksum", "wrong_prefix", "truncated", "non_base58_char", "lowercased", "evm_format":
				candidates = append(candidates, c.Input)
			}
		}
	}
	for i, a := range known {
		if i == 3 {
			break
		}
		candidates = append(candidates, a[:len(a)-1]) // truncated
		switch chain {
		case onchainqa.ChainEVM:
			candidates = append(candidates, a[:5]+"g"+a[6:], a+"0") // a non-hex digit; 41 digits
		case onchainqa.ChainTron:
			candidates = append(candidates, a[:len(a)-1]+nextBase58(a[len(a)-1])) // last character changed
		case onchainqa.ChainSol:
			candidates = append(candidates, a[:5]+"0"+a[6:], a[:32]) // '0' is not base58; far too short
		}
	}
	var out []string
	for _, c := range candidates {
		v, err := b.qa.ValidateAddressOn(ctx, chain, c)
		if err != nil {
			return nil, err
		}
		if !v.Valid {
			out = append(out, c)
		}
	}
	return out, nil
}

// ask sends one address to GoPlus, waiting out rate limits. ok is false if it never got an answer.
func (b *bench) ask(ctx context.Context, chain, address string) (provider.GoPlusAnswer, bool) {
	q := lookup.Query{Address: address, Chain: chain}
	if chain == onchainqa.ChainEVM {
		q.Network = "ethereum"
	}
	chainID, _ := provider.GoPlusChainID(q)
	for attempt := 0; attempt < 4; attempt++ {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		ans, err := b.gp.Query(c, chainID, address)
		cancel()
		time.Sleep(b.delay)
		if err == nil {
			return ans, true
		}
		wait := time.Duration(attempt+1) * 2 * time.Second
		if errors.Is(err, provider.ErrRateLimited) {
			wait = 30 * time.Second
		}
		time.Sleep(wait)
	}
	fmt.Fprintf(os.Stderr, "  no answer for %q on %s\n", address, chain)
	return provider.GoPlusAnswer{}, false
}

func loadList(path string) (map[string][]provider.SanctionedParty, string, error) {
	var r io.ReadCloser
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, "", err
		}
		r = f
	} else {
		fmt.Fprintln(os.Stderr, "downloading the OFAC list…")
		res, err := (&http.Client{Timeout: 3 * time.Minute}).Get(provider.OFACListURL)
		if err != nil {
			return nil, "", err
		}
		if res.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("download: HTTP %d", res.StatusCode)
		}
		r = res.Body
	}
	defer r.Close()
	return provider.ParseSDN(r)
}

// spread returns up to n of addrs, evenly spaced over the sorted list, so a rerun on the same list
// checks the same addresses.
func spread(addrs []string, n int) []string {
	sort.Strings(addrs)
	if len(addrs) <= n {
		return addrs
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, addrs[i*len(addrs)/n])
	}
	return out
}

const base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func nextBase58(c byte) string {
	i := strings.IndexByte(base58, c)
	return string(base58[(i+1)%len(base58)])
}
