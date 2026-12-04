// SPDX-License-Identifier: Apache-2.0
package webhook

import (
	"context"
	"fmt"
	edgedns "github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/dns"
	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/edgegrid"
	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/session"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sigs.k8s.io/external-dns/endpoint"
	externaldns "sigs.k8s.io/external-dns/pkg/apis/externaldns"
	"sigs.k8s.io/external-dns/plan"
	upstream "sigs.k8s.io/external-dns/provider/webhook"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExternalDNS024ClientContract(t *testing.T) {
	p, m := fixture(t, false)
	api, probes := Handlers(p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	server := httptest.NewServer(api)
	defer server.Close()
	client, err := upstream.New(context.Background(), &externaldns.Config{WebhookProviderURL: server.URL, WebhookProviderReadTimeout: time.Second, WebhookProviderWriteTimeout: time.Second, WebhookProviderMaxBodySize: MaxBodyBytes}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !client.GetDomainFilter().Match("api.example.test") {
		t.Fatal("filter negotiation failed")
	}
	adjusted, err := client.AdjustEndpoints([]*endpoint.Endpoint{ep("API.EXAMPLE.TEST.", "A", "192.0.2.1"), ep("owner.api.example.test", "TXT", `"heritage=external-dns,external-dns/owner=cp"`)})
	if err != nil {
		t.Fatal(err)
	}
	if adjusted[0].DNSName != "api.example.test" {
		t.Fatal(adjusted)
	}
	if err := client.ApplyChanges(context.Background(), &plan.Changes{Create: adjusted}); err != nil {
		t.Fatal(err)
	}
	records, err := client.Records(context.Background())
	if err != nil || len(records) != 2 || len(m.writes) != 2 {
		t.Fatal(records, err)
	}
	probe := httptest.NewRecorder()
	probes.ServeHTTP(probe, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(probe.Body.String(), `operation="apply",status="204"`) {
		t.Fatal(probe.Body.String())
	}
}
func TestHTTPRejectsBadRequests(t *testing.T) {
	p, m := fixture(t, false)
	api, probes := Handlers(p, nil)
	tests := []struct {
		method, path, accept, body string
		code                       int
	}{
		{"GET", "/", "application/external.dns.webhook+json;version=2", "", 406},
		{"GET", "/", "application/external.dns.webhook+json;version=1;q=0", "", 406},
		{"GET", "/", "application/external.dns.webhook+json;version=1", "", 200},
		{"POST", "/records", "", "null", 400},
		{"POST", "/records", "", "{} {}", 400},
		{"POST", "/records", "", `{"create":[null]}`, 400},
		{"DELETE", "/records", "", "", 405},
		{"GET", "/unknown", "", "", 404},
	}
	for _, test := range tests {
		t.Run(fmt.Sprintf("%s %s %d", test.method, test.path, test.code), func(t *testing.T) {
			req := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			req.Header.Set("Content-Type", MediaType)
			if test.accept != "" {
				req.Header.Set("Accept", test.accept)
			}
			w := httptest.NewRecorder()
			api.ServeHTTP(w, req)
			if w.Code != test.code {
				t.Fatalf("got %d: %s", w.Code, w.Body.String())
			}
		})
	}
	if len(m.writes) != 0 {
		t.Fatal(m.writes)
	}
	w := httptest.NewRecorder()
	probes.ServeHTTP(w, httptest.NewRequest("POST", "/records", nil))
	if w.Code != 404 {
		t.Fatal("probe port exposes API")
	}
	if status(&edgedns.Error{StatusCode: 429}) != 503 || status(&edgedns.Error{StatusCode: 403}) != 403 {
		t.Fatal("incorrect retry mapping")
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestSDKRecordScopedWrites(t *testing.T) {
	var calls []string
	httpClient := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		code := 200
		data := `{"metadata":{"page":1,"lastPage":1},"recordsets":[]}`
		if r.Method == "POST" {
			code = 201
			data = "{}"
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), `"rdata":["192.0.2.1"]`) {
				t.Fatalf("SDK body: %s", b)
			}
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(data)), Header: make(http.Header), Request: r}, nil
	})}
	sess, err := session.New(session.WithClient(httpClient), session.WithSigner(&edgegrid.Config{Host: "unit.invalid", ClientToken: "unit", ClientSecret: "unit", AccessToken: "unit", MaxBody: edgegrid.MaxBodySize}))
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(edgedns.Client(sess), []string{"example.test"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	apply(t, p, &plan.Changes{Create: []*endpoint.Endpoint{ep("api.example.test", "A", "192.0.2.1")}})
	expected := []string{"GET /config-dns/v2/zones/example.test/recordsets", "POST /config-dns/v2/zones/example.test/names/api.example.test/types/A"}
	if !slices.Equal(calls, expected) {
		t.Fatal(calls)
	}
}

func TestRequestBodyLimit(t *testing.T) {
	p, m := fixture(t, false)
	api, _ := Handlers(p, nil)
	// An oversized unknown field must still count towards the body limit.
	req := httptest.NewRequest("POST", "/records", io.MultiReader(strings.NewReader(`{"extra":"`), strings.NewReader(strings.Repeat("x", int(MaxBodyBytes))), strings.NewReader(`"}`)))
	req.Header.Set("Content-Type", MediaType)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge || len(m.writes) != 0 {
		t.Fatalf("status=%d writes=%v", w.Code, m.writes)
	}
}
