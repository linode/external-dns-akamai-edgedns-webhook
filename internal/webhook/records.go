// SPDX-License-Identifier: Apache-2.0
package webhook

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	edgedns "github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/dns"
	dnswire "github.com/miekg/dns"
	"sigs.k8s.io/external-dns/endpoint"
)

func name(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func validName(s string, wildcard bool) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i, label := range strings.Split(s, ".") {
		if wildcard && i == 0 && label == "*" {
			continue
		}
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			allowed := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !allowed {
				return false
			}
		}
	}
	return true
}

func supported(t string) bool { return t == "A" || t == "AAAA" || t == "CNAME" || t == "TXT" }

func canonical(e *endpoint.Endpoint) (*endpoint.Endpoint, error) {
	if e == nil {
		return nil, fmt.Errorf("nil endpoint")
	}
	out := *e
	out.DNSName = name(e.DNSName)
	if !validName(out.DNSName, true) {
		return nil, fmt.Errorf("invalid DNS name")
	}
	if !supported(out.RecordType) {
		return nil, fmt.Errorf("unsupported record type %q", out.RecordType)
	}
	if out.SetIdentifier != "" || len(out.ProviderSpecific) != 0 {
		return nil, fmt.Errorf("routing properties are unsupported")
	}
	if out.RecordTTL < 0 || out.RecordTTL > 2147483647 {
		return nil, fmt.Errorf("TTL outside supported range")
	}
	if out.RecordTTL == 0 {
		out.RecordTTL = 600
	}
	if len(e.Targets) == 0 {
		return nil, fmt.Errorf("empty record set")
	}
	out.Targets = make(endpoint.Targets, 0, len(e.Targets))
	for _, target := range e.Targets {
		switch out.RecordType {
		case "A", "AAAA":
			ip, err := netip.ParseAddr(target)
			if err != nil || ip.Zone() != "" || out.RecordType == "A" && !ip.Is4() || out.RecordType == "AAAA" && (!ip.Is6() || ip.Is4In6()) {
				return nil, fmt.Errorf("invalid IP target")
			}
			target = ip.String()
		case "CNAME":
			target = name(target)
			if !validName(target, false) {
				return nil, fmt.Errorf("invalid CNAME target")
			}
		case "TXT":
			// Edge DNS uses DNS master-file RDATA, as does the TXT registry. Parse
			// through a DNS library; never substitute or remove interior characters.
			if strings.ContainsAny(target, "\r\n") || !strings.HasPrefix(target, "\"") {
				return nil, fmt.Errorf("TXT targets must use quoted master-file format")
			}
			rr, err := dnswire.NewRR("validation.invalid. 600 IN TXT " + target)
			if err != nil {
				return nil, fmt.Errorf("invalid TXT presentation")
			}
			txt, ok := rr.(*dnswire.TXT)
			if !ok {
				return nil, fmt.Errorf("invalid TXT record")
			}
			for _, part := range txt.Txt {
				if len(part) > 255 {
					return nil, fmt.Errorf("TXT segment exceeds 255 bytes")
				}
			}
			target = strings.TrimPrefix(rr.String(), rr.Header().String())
		}
		out.Targets = append(out.Targets, target)
	}
	slices.Sort(out.Targets)
	out.Targets = slices.Compact(out.Targets)
	if out.RecordType == "CNAME" && len(out.Targets) != 1 {
		return nil, fmt.Errorf("CNAME requires exactly one target")
	}
	return &out, nil
}

func key(e *endpoint.Endpoint) string { return e.DNSName + "/" + e.RecordType }
func equal(a, b *endpoint.Endpoint) bool {
	return a != nil && b != nil && a.RecordTTL == b.RecordTTL && slices.Equal(a.Targets, b.Targets)
}
func body(e *endpoint.Endpoint) *edgedns.RecordBody {
	ttl := int(e.RecordTTL)
	targets := slices.Clone([]string(e.Targets))
	if e.RecordType == "CNAME" {
		targets[0] += "."
	}
	return &edgedns.RecordBody{Name: e.DNSName, RecordType: e.RecordType, TTL: &ttl, Target: targets}
}
