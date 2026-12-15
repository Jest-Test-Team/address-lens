// Command coverage measures how well GoPlus flags addresses known to be bad: a sample of the
// addresses on the OFAC sanctions list, per chain. GoPlus has a "sanctioned" label, so a provider
// covering a chain should flag every one of them.
//
// It writes internal/provider/goplus_coverage.json, which the server embeds: on a chain where
// GoPlus flags fewer than half, its "no record" answers carry a caveat. Rerun it to refresh:
//
//	go run ./cmd/coverage                       # download the OFAC list, 30 addresses per chain
//	go run ./cmd/coverage -list SDN.XML -sample 50
//
// Chains are detected with onchain-qa from the address itself, not from the list's currency label:
// "USDT" entries are TRON, Ethereum and Bitcoin addresses.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"time"

	onchainqa "github.com/Jest-Test-Team/onchain-qa/go"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
	"github.com/Jest-Test-Team/address-lens/internal/provider"
)

func main() {
	list := flag.String("list", "", "a local SDN.XML; default: download it from the Treasury")
	sample := flag.Int("sample", 30, "addresses to check per chain")
	out := flag.String("out", "internal/provider/goplus_coverage.json", "where to write the result")
	delay := flag.Duration("delay", 1500*time.Millisecond, "pause between GoPlus calls")
	flag.Parse()
	if err := run(*list, *sample, *out, *delay); err != nil {
		fmt.Fprintln(os.Stderr, "coverage:", err)
		os.Exit(1)
	}
}

func run(listPath string, sample int, outPath string, delay time.Duration) error {
	ctx := context.Background()
	var r io.ReadCloser
	if listPath != "" {
		f, err := os.Open(listPath)
		if err != nil {
			return err
		}
		r = f
	} else {
		fmt.Fprintln(os.Stderr, "downloading the OFAC list…")
		res, err := (&http.Client{Timeout: 3 * time.Minute}).Get(provider.OFACListURL)
		if err != nil {
			return err
		}
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("download: HTTP %d", res.StatusCode)
		}
		r = res.Body
	}
	index, published, err := provider.ParseSDN(r)
	r.Close()
	if err != nil {
		return err
	}

	qa, err := onchainqa.New(ctx)
	if err != nil {
		return err
	}
	defer qa.Close(ctx) //nolint:errcheck

	// Group the listed addresses by the chain they are valid on.
	byChain := map[string][]string{}
	for addr := range index {
		d, err := qa.DetectChain(ctx, addr)
		if err != nil {
			return err
		}
		if len(d.Matches) == 1 {
			byChain[d.Matches[0].Chain] = append(byChain[d.Matches[0].Chain], addr)
		}
	}

	gp := provider.NewGoPlus(provider.NewHTTPClient())
	result := provider.Coverage{
		Measured: time.Now().UTC().Format("2006-01-02"),
		Chains:   map[string]provider.ChainCoverage{},
	}
	for _, chain := range []string{onchainqa.ChainTron, onchainqa.ChainEVM, onchainqa.ChainSol} {
		addrs := spread(byChain[chain], sample)
		var c provider.ChainCoverage
		for _, a := range addrs {
			q := lookup.Query{Address: a, Chain: chain}
			if chain == onchainqa.ChainEVM {
				q.Network = "ethereum"
			}
			res := lookupWithRetry(ctx, gp, q)
			time.Sleep(delay)
			switch res.Status {
			case lookup.StatusFlagged:
				c.Checked++
				c.Flagged++
			case lookup.StatusNoRecord:
				c.Checked++
			default:
				fmt.Fprintf(os.Stderr, "  skipped %s on %s: %s\n", a, chain, res.Summary)
			}
		}
		result.Chains[chain] = c
		fmt.Printf("%-5s listed %4d  checked %3d  flagged %3d\n", chain, len(byChain[chain]), c.Checked, c.Flagged)
	}
	result.Source = fmt.Sprintf("OFAC SDN list published %s; up to %d addresses per chain, spread evenly over the sorted list", published, sample)

	b, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, append(b, '\n'), 0o644)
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

func lookupWithRetry(ctx context.Context, gp *provider.GoPlus, q lookup.Query) lookup.Result {
	var res lookup.Result
	for attempt := 0; attempt < 3; attempt++ {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		res = gp.Lookup(c, q)
		cancel()
		if res.Status == lookup.StatusFlagged || res.Status == lookup.StatusNoRecord {
			return res
		}
		wait := time.Duration(attempt+1) * 2 * time.Second
		if res.Status == lookup.StatusQuotaExceeded {
			wait = 30 * time.Second
		}
		time.Sleep(wait)
	}
	return res
}
