// Command address-lens serves the address lookup page and API.
//
// Environment:
//
//	PORT                  port to listen on (default 8080)
//	CHAINABUSE_API_KEY    Chainabuse API key; without it that card links to the website instead
//	CHAINALYSIS_API_KEY   optional: adds a Chainalysis sanctions card
//	OFAC_LIST_URL         optional: where to download the OFAC SDN list (default: the Treasury)
//	CLIENT_IP_HEADER      header the hosting edge sets to the client address (Render: X-Forwarded-For)
//	LOOKUPS_PER_MINUTE    lookups one client may run per minute (default 10)
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	onchainqa "github.com/Jest-Test-Team/onchain-qa/go"

	"github.com/Jest-Test-Team/address-lens/internal/lookup"
	"github.com/Jest-Test-Team/address-lens/internal/provider"
	"github.com/Jest-Test-Team/address-lens/internal/server"
)

// version is set at build time: -ldflags "-X main.version=$SHA". On Render, the deployed
// commit is used when no version was built in.
var version = "dev"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("exit", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	if version == "dev" {
		if sha := os.Getenv("RENDER_GIT_COMMIT"); sha != "" {
			version = sha
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	qa, err := onchainqa.New(ctx)
	if err != nil {
		return err
	}
	defer qa.Close(context.Background()) //nolint:errcheck

	client := provider.NewHTTPClient()
	ofac := provider.NewOFAC(&http.Client{Timeout: 3 * time.Minute}, log)
	if u := os.Getenv("OFAC_LIST_URL"); u != "" {
		ofac.URL = u
	}
	ofac.Start(ctx)
	providers := []lookup.Provider{
		provider.NewGoPlus(client),
		ofac,
		provider.NewChainabuse(os.Getenv("CHAINABUSE_API_KEY"), client),
	}
	if key := os.Getenv("CHAINALYSIS_API_KEY"); key != "" {
		providers = append(providers, provider.NewChainalysis(key, client))
	}
	for _, p := range providers {
		log.Info("provider", "id", p.Info().ID)
	}
	svc := lookup.NewService(qa, providers, 8*time.Second)

	perMinute := 10
	if v := os.Getenv("LOOKUPS_PER_MINUTE"); v != "" {
		if perMinute, err = strconv.Atoi(v); err != nil {
			return errors.New("LOOKUPS_PER_MINUTE must be a number")
		}
	}
	handler := server.New(svc, server.Config{
		Version:          version,
		ClientIPHeader:   os.Getenv("CLIENT_IP_HEADER"),
		LookupsPerMinute: perMinute,
	}, log)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "port", port, "version", version, "onchain_qa", qa.Version)
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}
