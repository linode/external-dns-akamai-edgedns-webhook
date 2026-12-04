// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/dns"
	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/edgegrid"
	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/session"
	"github.com/linode/external-dns-akamai-edgedns-webhook/internal/webhook"
)

var version = "dev"

type configuration struct {
	zones                         []string
	listen, health, file, section string
	dryRun                        bool
}

func credentials(c configuration) (*edgegrid.Config, error) {
	values := []string{os.Getenv("AKAMAI_HOST"), os.Getenv("AKAMAI_CLIENT_TOKEN"), os.Getenv("AKAMAI_CLIENT_SECRET"), os.Getenv("AKAMAI_ACCESS_TOKEN")}
	count := 0
	for _, v := range values {
		if v != "" {
			count++
		}
	}
	if c.file != "" {
		if count != 0 {
			return nil, fmt.Errorf("choose .edgerc or environment credentials, not both")
		}
		return edgegrid.New(edgegrid.WithFile(c.file), edgegrid.WithSection(c.section))
	}
	if count != 4 {
		return nil, fmt.Errorf("provide --edgerc or all four AKAMAI_HOST/CLIENT_TOKEN/CLIENT_SECRET/ACCESS_TOKEN environment variables")
	}
	host := values[0]
	for _, ch := range host {
		allowed := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '-'
		if !allowed {
			return nil, fmt.Errorf("AKAMAI_HOST must be a hostname without a URL scheme or path")
		}
	}
	return &edgegrid.Config{Host: host, ClientToken: values[1], ClientSecret: values[2], AccessToken: values[3], AccountKey: os.Getenv("AKAMAI_ACCOUNT_KEY"), MaxBody: edgegrid.MaxBodySize}, nil
}

func run(ctx context.Context, log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("external-dns-akamai-edgedns-webhook", flag.ContinueOnError)
	var c configuration
	var printVersion bool
	fs.Func("zone", "Exact Edge DNS zone to manage; repeat for additional zones", func(v string) error { c.zones = append(c.zones, v); return nil })
	fs.StringVar(&c.listen, "listen", "127.0.0.1:8888", "Loopback-only webhook address")
	fs.StringVar(&c.health, "health-listen", ":8080", "Health and metrics address")
	fs.StringVar(&c.file, "edgerc", "", "Explicit .edgerc file; no implicit fallback")
	fs.StringVar(&c.section, "edgerc-section", "default", ".edgerc section")
	fs.BoolVar(&c.dryRun, "dry-run", true, "Suppress writes; set false explicitly to apply")
	fs.BoolVar(&printVersion, "version", false, "Print version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if printVersion {
		fmt.Println(version)
		return nil
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	host, _, err := net.SplitHostPort(c.listen)
	if err != nil {
		return fmt.Errorf("invalid --listen address")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("--listen must use a loopback IP address")
	}
	signer, err := credentials(c)
	if err != nil {
		return err
	}
	client, err := session.New(session.WithSigner(signer), session.WithClient(&http.Client{Timeout: 20 * time.Second}))
	if err != nil {
		return fmt.Errorf("initialize Akamai client")
	}
	provider, err := webhook.New(dns.Client(client), c.zones, c.dryRun, log)
	if err != nil {
		return err
	}
	api, probes := webhook.Handlers(provider, log)
	// Bind both ports before announcing readiness, so a port conflict fails fast.
	apiListener, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	defer func() { _ = apiListener.Close() }() // Serve/Shutdown may already have closed it.
	probeListener, err := net.Listen("tcp", c.health)
	if err != nil {
		return err
	}
	defer func() { _ = probeListener.Close() }()
	makeServer := func(h http.Handler) *http.Server {
		return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 60 * time.Second}
	}
	apiServer, probeServer := makeServer(api), makeServer(probes)
	result := make(chan error, 2)
	go func() { result <- apiServer.Serve(apiListener) }()
	go func() { result <- probeServer.Serve(probeListener) }()
	log.Info("webhook started", "version", version, "dry_run", c.dryRun, "zones", c.zones)
	select {
	case <-ctx.Done():
		err = nil
	case err = <-result:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if shutdownErr := apiServer.Shutdown(shutdownCtx); shutdownErr != nil {
		_ = apiServer.Close()
	}
	if shutdownErr := probeServer.Shutdown(shutdownCtx); shutdownErr != nil {
		_ = probeServer.Close()
	}
	return err
}
func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, log, os.Args[1:]); err != nil {
		log.Error("webhook stopped", "error", err)
		os.Exit(1)
	}
}
