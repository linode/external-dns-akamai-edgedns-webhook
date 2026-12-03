// SPDX-License-Identifier: Apache-2.0
package webhook

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	edgedns "github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/dns"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

// API is the subset of the public Akamai SDK needed by this provider.
type API interface {
	GetRecordSets(context.Context, edgedns.GetRecordSetsRequest) (*edgedns.GetRecordSetsResponse, error)
	CreateRecord(context.Context, edgedns.CreateRecordRequest) error
	UpdateRecord(context.Context, edgedns.UpdateRecordRequest) error
	DeleteRecord(context.Context, edgedns.DeleteRecordRequest) error
}

type Provider struct {
	api    API
	zones  []string
	dryRun bool
	gate   chan struct{}
	log    *slog.Logger
}

// New requires exact zone names; an empty list never implies account-wide access.
func New(api API, zones []string, dryRun bool, log *slog.Logger) (*Provider, error) {
	if api == nil || len(zones) == 0 {
		return nil, fmt.Errorf("an API client and at least one --zone are required")
	}
	selected := make([]string, 0, len(zones))
	unique := make(map[string]bool)
	for _, zone := range zones {
		zone = name(zone)
		if !validName(zone, false) || !strings.Contains(zone, ".") {
			return nil, fmt.Errorf("invalid zone name")
		}
		if !unique[zone] {
			selected = append(selected, zone)
			unique[zone] = true
		}
	}
	slices.SortFunc(selected, func(a, b string) int { return len(b) - len(a) })
	if log == nil {
		log = slog.Default()
	}
	return &Provider{api: api, zones: selected, dryRun: dryRun, gate: make(chan struct{}, 1), log: log}, nil
}
func (p *Provider) Filter() *endpoint.DomainFilter {
	return endpoint.NewDomainFilter(slices.Clone(p.zones))
}
func (p *Provider) zone(n string) string {
	for _, z := range p.zones {
		if n == z || strings.HasSuffix(n, "."+z) {
			return z
		}
	}
	return ""
}

// Records fails the entire read on an API or decoding failure; a partial zone
// view could otherwise cause ExternalDNS to construct an unsafe plan.
func (p *Provider) Records(ctx context.Context) ([]*endpoint.Endpoint, error) {
	out := make([]*endpoint.Endpoint, 0)
	seen := make(map[string]bool)
	for _, zone := range p.zones {
		for page := 1; ; page++ {
			response, err := p.api.GetRecordSets(ctx, edgedns.GetRecordSetsRequest{Zone: zone, QueryArgs: &edgedns.RecordSetQueryArgs{Page: page, PageSize: 500}})
			if err != nil {
				return nil, fmt.Errorf("read zone %s: %w", zone, err)
			}
			if response == nil {
				return nil, fmt.Errorf("nil record-set response")
			}
			for _, r := range response.RecordSets {
				if !supported(r.Type) || p.zone(name(r.Name)) != zone {
					continue
				}
				e, err := canonical(&endpoint.Endpoint{DNSName: r.Name, RecordType: r.Type, RecordTTL: endpoint.TTL(r.TTL), Targets: r.Rdata})
				if err != nil {
					return nil, fmt.Errorf("invalid API record in zone %s: %w", zone, err)
				}
				// TTL zero in the API is an explicit uncached record, not an unset TTL.
				e.RecordTTL = endpoint.TTL(r.TTL)
				if seen[key(e)] {
					return nil, fmt.Errorf("duplicate record across API pages")
				}
				seen[key(e)] = true
				out = append(out, e)
			}
			if response.Metadata.Page > 0 && response.Metadata.Page != page {
				return nil, fmt.Errorf("unexpected record-set page")
			}
			last := response.Metadata.LastPage
			if last == 0 {
				size := response.Metadata.PageSize
				if size == 0 {
					size = 500
				}
				last = (response.Metadata.TotalElements + size - 1) / size
				if response.Metadata.TotalElements == 0 && len(response.RecordSets) == size {
					last = page + 1
				}
			}
			if last <= page {
				break
			}
			if len(response.RecordSets) == 0 {
				return nil, fmt.Errorf("empty intermediate record-set page")
			}
		}
	}
	slices.SortFunc(out, func(a, b *endpoint.Endpoint) int { return strings.Compare(key(a), key(b)) })
	return out, nil
}

func (p *Provider) Adjust(input []*endpoint.Endpoint) ([]*endpoint.Endpoint, error) {
	out := make([]*endpoint.Endpoint, 0, len(input))
	for _, e := range input {
		adjusted, err := canonical(e)
		if err != nil {
			return nil, err
		}
		if p.zone(adjusted.DNSName) == "" {
			return nil, fmt.Errorf("record outside configured zones")
		}
		out = append(out, adjusted)
	}
	return out, nil
}

type operation struct {
	kind, zone   string
	desired, old *endpoint.Endpoint
}

// Apply preflights the complete plan before the first write, then uses only
// record-scoped API calls. UpdateOld is a stale-plan check, not a deletion list.
func (p *Provider) Apply(ctx context.Context, changes *plan.Changes) error {
	select {
	case p.gate <- struct{}{}:
		defer func() { <-p.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if changes == nil {
		return badInput(fmt.Errorf("missing change plan"))
	}
	if len(changes.UpdateNew) != len(changes.UpdateOld) {
		return badInput(fmt.Errorf("unpaired update endpoints"))
	}
	var ops []operation
	used := make(map[string]bool)
	add := func(kind string, e, old *endpoint.Endpoint) error {
		v, err := canonical(e)
		if err != nil {
			return badInput(err)
		}
		z := p.zone(v.DNSName)
		if z == "" {
			return badInput(fmt.Errorf("record outside configured zones"))
		}
		if used[key(v)] {
			return badInput(fmt.Errorf("multiple operations for one record set"))
		}
		used[key(v)] = true
		var previous *endpoint.Endpoint
		if old != nil {
			previous, err = canonicalPrevious(old)
			if err != nil {
				return badInput(err)
			}
			if key(previous) != key(v) {
				return badInput(fmt.Errorf("update changes the record identity"))
			}
		}
		ops = append(ops, operation{kind: kind, zone: z, desired: v, old: previous})
		return nil
	}
	for _, e := range changes.Create {
		if err := add("create", e, nil); err != nil {
			return badInput(err)
		}
	}
	oldByKey := make(map[string]*endpoint.Endpoint)
	for _, e := range changes.UpdateOld {
		v, err := canonicalPrevious(e)
		if err != nil {
			return badInput(err)
		}
		if oldByKey[key(v)] != nil {
			return badInput(fmt.Errorf("duplicate updateOld"))
		}
		oldByKey[key(v)] = v
	}
	for _, e := range changes.UpdateNew {
		v, err := canonical(e)
		if err != nil {
			return badInput(err)
		}
		old := oldByKey[key(v)]
		if old == nil {
			return badInput(fmt.Errorf("updateOld identity mismatch"))
		}
		if err := add("update", v, old); err != nil {
			return badInput(err)
		}
	}
	for _, e := range changes.Delete {
		if err := add("delete", e, e); err != nil {
			return badInput(err)
		}
	}
	if len(ops) == 0 {
		return nil
	}
	// Deletes precede creates to permit A/AAAA-to-CNAME transitions.
	slices.SortStableFunc(ops, func(a, b operation) int {
		if a.kind == "delete" && b.kind != "delete" {
			return -1
		}
		if b.kind == "delete" && a.kind != "delete" {
			return 1
		}
		return 0
	})
	records, err := p.Records(ctx)
	if err != nil {
		return err
	}
	current := make(map[string]*endpoint.Endpoint, len(records))
	for _, e := range records {
		current[key(e)] = e
	}
	pending := make([]operation, 0, len(ops))
	for _, op := range ops {
		existing := current[key(op.desired)]
		if op.kind == "delete" {
			if existing == nil {
				continue
			}
			if !equal(existing, op.old) {
				return &stalePlan{}
			}
		} else {
			if equal(existing, op.desired) {
				continue
			}
			if existing != nil && (op.old == nil || !equal(existing, op.old)) {
				return &stalePlan{}
			}
		}
		pending = append(pending, op)
	}
	for _, op := range pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.dryRun {
			p.log.InfoContext(ctx, "DNS change suppressed", "operation", op.kind, "zone", op.zone, "name", op.desired.DNSName, "type", op.desired.RecordType)
			continue
		}
		if op.kind == "delete" {
			err = p.api.DeleteRecord(ctx, edgedns.DeleteRecordRequest{Zone: op.zone, Name: op.desired.DNSName, RecordType: op.desired.RecordType})
			var apiErr *edgedns.Error
			if errors.As(err, &apiErr) && apiErr.StatusCode == 404 {
				err = nil
			}
		} else if current[key(op.desired)] == nil {
			err = p.api.CreateRecord(ctx, edgedns.CreateRecordRequest{Zone: op.zone, Record: body(op.desired)})
		} else {
			err = p.api.UpdateRecord(ctx, edgedns.UpdateRecordRequest{Zone: op.zone, Record: body(op.desired)})
		}
		if err != nil {
			return fmt.Errorf("%s record in zone %s: %w", op.kind, op.zone, err)
		}
		p.log.InfoContext(ctx, "DNS change applied", "operation", op.kind, "zone", op.zone, "name", op.desired.DNSName, "type", op.desired.RecordType)
	}
	return nil
}

type stalePlan struct{}

func (*stalePlan) Error() string { return "DNS state changed since planning; reconcile again" }

// Existing TTL zero is meaningful; only desired endpoints receive a default.
func canonicalPrevious(e *endpoint.Endpoint) (*endpoint.Endpoint, error) {
	v, err := canonical(e)
	if err == nil {
		v.RecordTTL = e.RecordTTL
	}
	return v, err
}
