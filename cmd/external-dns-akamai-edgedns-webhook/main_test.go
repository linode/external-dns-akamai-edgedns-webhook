// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
)

func TestCredentialsDoNotFallBack(t *testing.T) {
	for _, k := range []string{"AKAMAI_HOST", "AKAMAI_CLIENT_TOKEN", "AKAMAI_CLIENT_SECRET", "AKAMAI_ACCESS_TOKEN", "AKAMAI_ACCOUNT_KEY"} {
		t.Setenv(k, "")
	}
	if _, err := credentials(configuration{}); err == nil {
		t.Fatal("missing credentials accepted")
	}
	t.Setenv("AKAMAI_HOST", "unit.invalid")
	if _, err := credentials(configuration{file: "/does/not/exist"}); err == nil {
		t.Fatal("mixed credentials accepted")
	}
	t.Setenv("AKAMAI_CLIENT_TOKEN", "test")
	t.Setenv("AKAMAI_CLIENT_SECRET", "test")
	t.Setenv("AKAMAI_ACCESS_TOKEN", "test")
	if _, err := credentials(configuration{}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AKAMAI_HOST", "https://unit.invalid/path")
	if _, err := credentials(configuration{}); err == nil {
		t.Fatal("URL accepted as host")
	}
}

func TestRunConfigurationAndShutdown(t *testing.T) {
	for _, k := range []string{"AKAMAI_HOST", "AKAMAI_CLIENT_TOKEN", "AKAMAI_CLIENT_SECRET", "AKAMAI_ACCESS_TOKEN"} {
		t.Setenv(k, "test")
	}
	t.Setenv("AKAMAI_HOST", "unit.invalid")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, args := range [][]string{{"--listen=0.0.0.0:8888"}, {"--zone=example.test", "unexpected"}, {"--listen=localhost:8888"}, {"--unknown"}} {
		if err := run(context.Background(), log, args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := run(ctx, log, []string{"--zone=example.test", "--listen=127.0.0.1:0", "--health-listen=127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
}
