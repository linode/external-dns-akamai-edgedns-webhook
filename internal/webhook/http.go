// SPDX-License-Identifier: Apache-2.0
package webhook

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	edgedns "github.com/akamai/AkamaiOPEN-edgegrid-golang/v15/pkg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

const MediaType = "application/external.dns.webhook+json;version=1"
const MaxBodyBytes int64 = 32 << 20

func status(err error) int {
	var large *payloadTooLarge
	if errors.As(err, &large) {
		return http.StatusRequestEntityTooLarge
	}
	var invalid *invalidInput
	if errors.As(err, &invalid) {
		return http.StatusBadRequest
	}
	var stale *stalePlan
	if errors.As(err, &stale) {
		return http.StatusServiceUnavailable
	}
	var apiErr *edgedns.Error
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case 401, 403:
			return http.StatusForbidden
		case 429:
			return http.StatusServiceUnavailable
		case 400:
			return http.StatusBadRequest
		}
	}
	return http.StatusBadGateway
}

// Handlers exposes separate muxes so readiness never exposes write endpoints.
func Handlers(p *Provider, log *slog.Logger) (http.Handler, http.Handler) {
	if log == nil {
		log = slog.Default()
	}
	registry := prometheus.NewRegistry()
	requests := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "edgedns_webhook_requests_total", Help: "Completed webhook operations."}, []string{"operation", "status"})
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "edgedns_webhook_request_duration_seconds", Help: "Webhook operation latency."}, []string{"operation"})
	registry.MustRegister(requests, duration)
	mux := http.NewServeMux()
	wrap := func(operation string, fn func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			tracked := &responseStatus{ResponseWriter: w, code: 200}
			w = tracked
			defer func() { _ = r.Body.Close() }() // The request has already been consumed.
			w.Header().Set("Content-Type", MediaType)
			err := fn(w, r)
			if err != nil {
				code := status(err)
				// API errors may contain credential or record data. Log only classification.
				log.WarnContext(r.Context(), "webhook operation failed", "operation", operation, "status", code)
				http.Error(w, http.StatusText(code), code)
			}
			requests.WithLabelValues(operation, strconv.Itoa(tracked.code)).Inc()
			duration.WithLabelValues(operation).Observe(time.Since(start).Seconds())
		}
	}
	mux.HandleFunc("GET /{$}", wrap("negotiate", func(w http.ResponseWriter, r *http.Request) error {
		if !accepts(r.Header.Values("Accept")) {
			http.Error(w, "unsupported webhook media type", http.StatusNotAcceptable)
			return nil
		}
		return writeJSON(w, p.Filter())
	}))
	mux.HandleFunc("GET /records", wrap("records", func(w http.ResponseWriter, r *http.Request) error {
		records, err := p.Records(r.Context())
		if err != nil {
			return err
		}
		return writeJSON(w, records)
	}))
	mux.HandleFunc("POST /adjustendpoints", wrap("adjust", func(w http.ResponseWriter, r *http.Request) error {
		var endpoints []*endpoint.Endpoint
		if err := decode(w, r, &endpoints); err != nil {
			return err
		}
		result, err := p.Adjust(endpoints)
		if err != nil {
			return badInput(err)
		}
		return writeJSON(w, result)
	}))
	mux.HandleFunc("POST /records", wrap("apply", func(w http.ResponseWriter, r *http.Request) error {
		var changes *plan.Changes
		if err := decode(w, r, &changes); err != nil {
			return err
		}
		if err := p.Apply(r.Context(), changes); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}))
	probes := http.NewServeMux()
	probes.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	probes.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	return mux, probes
}

func accepts(headers []string) bool {
	if len(headers) == 0 {
		return true
	}
	for _, header := range headers {
		for _, part := range strings.Split(header, ",") {
			kind, params, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err != nil {
				continue
			}
			if q, ok := params["q"]; ok {
				v, err := strconv.ParseFloat(q, 64)
				if err != nil || v <= 0 || v > 1 {
					continue
				}
			}
			if kind == "*/*" || kind == "application/*" || kind == "application/external.dns.webhook+json" && params["version"] == "1" {
				return true
			}
		}
	}
	return false
}

func decode(w http.ResponseWriter, r *http.Request, value any) error {
	ct, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	supportedType := ct == "application/json" || ct == "application/external.dns.webhook+json" && params["version"] == "1"
	if err != nil || !supportedType {
		return badInput(errors.New("unsupported content type"))
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(value); err != nil {
		return decodeError(err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple JSON values")
		}
		return decodeError(err)
	}
	return nil
}
func decodeError(err error) error {
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		return &payloadTooLarge{}
	}
	return badInput(errors.New("invalid JSON body"))
}

type payloadTooLarge struct{}

func (*payloadTooLarge) Error() string { return "request body too large" }

type responseStatus struct {
	http.ResponseWriter
	code    int
	written bool
}

func (w *responseStatus) WriteHeader(code int) {
	if !w.written {
		w.code = code
		w.written = true
		w.ResponseWriter.WriteHeader(code)
	}
}
func (w *responseStatus) Write(b []byte) (int, error) {
	if !w.written {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(b)
}
func writeJSON(w http.ResponseWriter, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) > int(MaxBodyBytes) {
		return errors.New("response exceeds protocol body limit")
	}
	_, err = w.Write(data)
	return err
}
