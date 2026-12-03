// SPDX-License-Identifier: Apache-2.0
package webhook

import (
	"context"
	"errors"
	edgedns "github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/dns"
	"io"
	"log/slog"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
	"slices"
	"strings"
	"testing"
)

type memoryAPI struct {
	records  map[string]edgedns.RecordSet
	writes   []string
	failAt   int
	attempts int
	pages    map[string]map[int]*edgedns.GetRecordSetsResponse
}

func (m *memoryAPI) GetRecordSets(_ context.Context, r edgedns.GetRecordSetsRequest) (*edgedns.GetRecordSetsResponse, error) {
	if m.pages != nil {
		return m.pages[r.Zone][r.QueryArgs.Page], nil
	}
	response := &edgedns.GetRecordSetsResponse{}
	for _, v := range m.records {
		if v.Name == r.Zone || strings.HasSuffix(v.Name, "."+r.Zone) {
			response.RecordSets = append(response.RecordSets, v)
		}
	}
	return response, nil
}
func (m *memoryAPI) write(kind, zone string, r *edgedns.RecordBody) error {
	m.attempts++
	if m.failAt == m.attempts {
		return &edgedns.Error{StatusCode: 503}
	}
	m.writes = append(m.writes, kind+":"+zone+":"+r.Name+":"+r.RecordType)
	m.records[r.Name+"/"+r.RecordType] = edgedns.RecordSet{Name: r.Name, Type: r.RecordType, TTL: *r.TTL, Rdata: slices.Clone(r.Target)}
	return nil
}
func (m *memoryAPI) CreateRecord(_ context.Context, r edgedns.CreateRecordRequest) error {
	return m.write("create", r.Zone, r.Record)
}
func (m *memoryAPI) UpdateRecord(_ context.Context, r edgedns.UpdateRecordRequest) error {
	return m.write("update", r.Zone, r.Record)
}
func (m *memoryAPI) DeleteRecord(_ context.Context, r edgedns.DeleteRecordRequest) error {
	m.writes = append(m.writes, "delete:"+r.Zone+":"+r.Name+":"+r.RecordType)
	delete(m.records, r.Name+"/"+r.RecordType)
	return nil
}
func fixture(t *testing.T, dry bool, zones ...string) (*Provider, *memoryAPI) {
	t.Helper()
	if len(zones) == 0 {
		zones = []string{"example.test"}
	}
	m := &memoryAPI{records: map[string]edgedns.RecordSet{}}
	p, err := New(m, zones, dry, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return p, m
}
func ep(n, typ, target string) *endpoint.Endpoint {
	return &endpoint.Endpoint{DNSName: n, RecordType: typ, RecordTTL: 600, Targets: []string{target}}
}
func apply(t *testing.T, p *Provider, c *plan.Changes) {
	t.Helper()
	if err := p.Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleAndReplay(t *testing.T) {
	p, m := fixture(t, false)
	a := ep("api.example.test", "A", "192.0.2.1")
	txt := ep("owner.api.example.test", "TXT", `"heritage=external-dns,external-dns/owner=cp"`)
	create := &plan.Changes{Create: []*endpoint.Endpoint{a, txt}}
	apply(t, p, create)
	apply(t, p, create)
	if len(m.writes) != 2 {
		t.Fatalf("replay performed writes: %v", m.writes)
	}
	b := ep(a.DNSName, "A", "192.0.2.2")
	apply(t, p, &plan.Changes{UpdateOld: []*endpoint.Endpoint{a}, UpdateNew: []*endpoint.Endpoint{b}})
	if !strings.HasPrefix(m.writes[2], "update:") {
		t.Fatal(m.writes)
	}
	if m.records[txt.DNSName+"/TXT"].Rdata[0] != txt.Targets[0] {
		t.Fatal("ownership TXT changed")
	}
	apply(t, p, &plan.Changes{Delete: []*endpoint.Endpoint{b, txt}})
	apply(t, p, &plan.Changes{Delete: []*endpoint.Endpoint{b, txt}})
	if len(m.records) != 0 || len(m.writes) != 5 {
		t.Fatal(m.records, m.writes)
	}
}
func TestPartialFailureCanBeReplayed(t *testing.T) {
	p, m := fixture(t, false)
	m.failAt = 2
	c := &plan.Changes{Create: []*endpoint.Endpoint{ep("a.example.test", "A", "192.0.2.1"), ep("b.example.test", "AAAA", "2001:db8::1")}}
	if p.Apply(context.Background(), c) == nil {
		t.Fatal("expected failure")
	}
	apply(t, p, c)
	if len(m.writes) != 2 {
		t.Fatal(m.writes)
	}
}
func TestWholePlanValidationBeforeWrites(t *testing.T) {
	tests := map[string]*plan.Changes{
		"outside":     {Create: []*endpoint.Endpoint{ep("good.example.test", "A", "192.0.2.1"), ep("badexample.test", "A", "192.0.2.1")}},
		"unsupported": {Create: []*endpoint.Endpoint{ep("api.example.test", "MX", "10 mail.example.test")}},
		"nil":         {Create: []*endpoint.Endpoint{nil}},
		"duplicate":   {Create: []*endpoint.Endpoint{ep("api.example.test", "A", "192.0.2.1"), ep("api.example.test", "A", "192.0.2.2")}},
		"unpaired":    {UpdateNew: []*endpoint.Endpoint{ep("api.example.test", "A", "192.0.2.1")}},
	}
	for n, c := range tests {
		t.Run(n, func(t *testing.T) {
			p, m := fixture(t, false)
			err := p.Apply(context.Background(), c)
			var invalid *invalidInput
			if !errors.As(err, &invalid) || len(m.writes) != 0 {
				t.Fatalf("err=%v writes=%v", err, m.writes)
			}
		})
	}
}
func TestDryRunAndStalePlan(t *testing.T) {
	p, m := fixture(t, true)
	a := ep("api.example.test", "A", "192.0.2.1")
	apply(t, p, &plan.Changes{Create: []*endpoint.Endpoint{a}})
	if len(m.writes) != 0 {
		t.Fatal("dry run wrote")
	}
	m.records[key(a)] = edgedns.RecordSet{Name: a.DNSName, Type: "A", TTL: 600, Rdata: []string{"192.0.2.3"}}
	err := p.Apply(context.Background(), &plan.Changes{Delete: []*endpoint.Endpoint{a}})
	var stale *stalePlan
	if !errors.As(err, &stale) {
		t.Fatalf("stale delete: %v", err)
	}
}
func TestZoneSelectionAndPagination(t *testing.T) {
	p, m := fixture(t, false, "example.test", "nested.example.test")
	m.pages = map[string]map[int]*edgedns.GetRecordSetsResponse{
		"nested.example.test": {1: {RecordSets: []edgedns.RecordSet{{Name: "api.nested.example.test", Type: "A", TTL: 300, Rdata: []string{"192.0.2.1"}}}}},
		"example.test": {
			1: {Metadata: edgedns.Metadata{Page: 1, LastPage: 2}, RecordSets: []edgedns.RecordSet{{Name: "a.example.test", Type: "A", TTL: 600, Rdata: []string{"192.0.2.2"}}}},
			2: {Metadata: edgedns.Metadata{Page: 2, LastPage: 2}, RecordSets: []edgedns.RecordSet{{Name: "b.example.test", Type: "AAAA", TTL: 600, Rdata: []string{"2001:db8::1"}}}},
		},
	}
	records, err := p.Records(context.Background())
	if err != nil || len(records) != 3 {
		t.Fatal(records, err)
	}
	if p.zone("api.nested.example.test") != "nested.example.test" || p.zone("badexample.test") != "" {
		t.Fatal("wrong zone")
	}
	m.pages["example.test"][2] = nil
	if _, err := p.Records(context.Background()); err == nil {
		t.Fatal("partial read accepted")
	}
}
func TestCNAMEMigrationDeletesFirst(t *testing.T) {
	p, m := fixture(t, false)
	a := ep("api.example.test", "A", "192.0.2.1")
	apply(t, p, &plan.Changes{Create: []*endpoint.Endpoint{a}})
	m.writes = nil
	apply(t, p, &plan.Changes{Delete: []*endpoint.Endpoint{a}, Create: []*endpoint.Endpoint{ep(a.DNSName, "CNAME", "target.example.test.")}})
	if !strings.HasPrefix(m.writes[0], "delete:") {
		t.Fatal(m.writes)
	}
}
func TestZeroTTLExistingRecord(t *testing.T) {
	p, m := fixture(t, false)
	m.records["api.example.test/A"] = edgedns.RecordSet{Name: "api.example.test", Type: "A", TTL: 0, Rdata: []string{"192.0.2.1"}}
	old := ep("api.example.test", "A", "192.0.2.1")
	old.RecordTTL = 0
	apply(t, p, &plan.Changes{UpdateOld: []*endpoint.Endpoint{old}, UpdateNew: []*endpoint.Endpoint{ep(old.DNSName, "A", "192.0.2.2")}})
}
func TestTXTAndAddressValidation(t *testing.T) {
	for _, v := range []string{`"plain"`, `"escaped \"quote\" and \\ slash"`, `"one" "two"`, `""`} {
		a, err := canonical(ep("txt.example.test", "TXT", v))
		if err != nil {
			t.Fatal(v, err)
		}
		b, err := canonical(a)
		if err != nil || !slices.Equal(a.Targets, b.Targets) {
			t.Fatal("unstable TXT", v, err)
		}
	}
	for _, e := range []*endpoint.Endpoint{ep("x.example.test", "A", "2001:db8::1"), ep("x.example.test", "AAAA", "192.0.2.1"), ep("x.example.test", "TXT", "unquoted")} {
		if _, err := canonical(e); err == nil {
			t.Fatal("accepted", e)
		}
	}
}
func TestCancelledWriterWait(t *testing.T) {
	p, _ := fixture(t, false)
	p.gate <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(p.Apply(ctx, &plan.Changes{}), context.Canceled) {
		t.Fatal("cancellation lost")
	}
}
