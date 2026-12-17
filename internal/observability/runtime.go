package observability

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

var (
	registry = prometheus.NewRegistry()
	calls    = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "switchyard_operation_duration_seconds",
		Help:    "Duration and result of control-plane and node operations.",
		Buckets: []float64{0.005, 0.025, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30},
	}, []string{"component", "operation", "result"})
	events = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "switchyard_events_total",
		Help: "Count of bounded coordination and authority events.",
	}, []string{"component", "event"})
	certificateExpiry = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "switchyard_certificate_expiry_timestamp_seconds",
		Help: "Unix timestamp at which a configured certificate expires.",
	}, []string{"kind", "subject"})
)

// TraceContext carries W3C trace headers without forwarding baggage.
var TraceContext = propagation.TraceContext{}

func init() {
	registry.MustRegister(calls, events, certificateExpiry, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
}

// alertedEvents are the counters deploy/observability/alerts.yaml evaluates with
// increase(). Prometheus computes no increase for a series whose first sample is
// already 1, so each is exported at 0 from startup; otherwise the first event
// after a restart would never raise its alert.
var alertedEvents = [][2]string{
	{"authority", "independent_check_failed"}, {"authority", "mirror_check_failed"}, {"authority", "leader_migration_failed"},
	{"coordinator", "blocked"}, {"rule-source-refresh", "rejected"}, {"rule-source-refresh", "busy"},
	{"agent", "external_conflict"},
	{"account-replication", "conflict"}, {"account-replication", "interrupted"},
	{"site_replication", "peer_unreachable"}, {"site_replication", "replication_interrupted"}, {"site_replication", "conflict_detected"},
}

func init() {
	for _, e := range alertedEvents {
		events.WithLabelValues(e[0], e[1]).Add(0)
	}
}

func Metrics() http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{MaxRequestsInFlight: 2, Timeout: 2 * time.Second})
}

// CertificateExpiry records one configured certificate's expiry. The kind is a
// fixed deployment role, not a request field.
func CertificateExpiry(kind, subject string, notAfter time.Time) {
	if kind == "" || subject == "" || notAfter.IsZero() {
		return
	}
	certificateExpiry.WithLabelValues(kind, subject).Set(float64(notAfter.Unix()))
}

// CertificateExpiriesFromPEM exports every certificate in a PEM bundle.
func CertificateExpiriesFromPEM(kind string, raw []byte) {
	rest := raw
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			return
		}
		rest = next
		certificates, err := x509.ParseCertificates(block.Bytes)
		if err != nil {
			continue
		}
		for _, certificate := range certificates {
			subject := certificate.Subject.CommonName
			if subject == "" && len(certificate.DNSNames) != 0 {
				subject = certificate.DNSNames[0]
			}
			if subject == "" {
				subject = certificate.Subject.String()
			}
			CertificateExpiry(kind, subject, certificate.NotAfter)
		}
	}
}

// ConfigureTracing installs a bounded batch processor when an OTLP endpoint is configured.
func ConfigureTracing(ctx context.Context) (func(context.Context) error, error) {
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" && os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") == "" {
		return func(context.Context) error { return nil }, nil
	}
	exporter, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, err
	}
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter, sdktrace.WithMaxQueueSize(1024), sdktrace.WithExportTimeout(3*time.Second)),
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", "switchyard"))),
	)
	otel.SetTracerProvider(provider)
	return provider.Shutdown, nil
}

// Begin is called with a fixed component and operation taken from program code.
func Begin(ctx context.Context, component, operation string, kind trace.SpanKind) (context.Context, func(error)) {
	start := time.Now()
	ctx, span := otel.Tracer("switchyard").Start(ctx, component+"."+operation, trace.WithSpanKind(kind))
	return ctx, func(err error) {
		result := "ok"
		if err != nil {
			result = "error"
			// Errors can contain intent or private configuration.
			span.SetStatus(codes.Error, "operation failed")
		}
		span.End()
		calls.WithLabelValues(component, operation, result).Observe(time.Since(start).Seconds())
	}
}

func Event(component, event string) {
	events.WithLabelValues(component, event).Inc()
}

func OperationID(ctx context.Context, id string) {
	// Only operation identifiers belong in spans. Keep identifiers out of
	// metrics and collect neither request fields nor credentials.
	if len(id) == 0 || len(id) > 128 {
		return
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return
		}
	}
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("switchyard.operation_id", id))
}

func GRPC(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if metadata, ok := metadata.FromIncomingContext(ctx); ok {
		ctx = TraceContext.Extract(ctx, propagation.MapCarrier{"traceparent": first(metadata.Get("traceparent")), "tracestate": first(metadata.Get("tracestate"))})
	}
	ctx, done := Begin(ctx, "api", info.FullMethod, trace.SpanKindServer)
	response, err := handler(ctx, request)
	done(err)
	return response, err
}

func first(values []string) string {
	if len(values) == 1 {
		return values[0]
	}
	return ""
}

var (
	siteReplicationConnected = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "switchyard_site_replication_peer_connected",
		Help: "1 while the peer site answers the replication handshake.",
	})
	siteReplicationConflicts = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "switchyard_site_replication_open_conflicts",
		Help: "Intent conflicts recorded at this site and not yet resolved.",
	})
)

func init() { registry.MustRegister(siteReplicationConnected, siteReplicationConflicts) }

// SiteReplication records the replicator's health for scraping and alert rules.
func SiteReplication(connected bool, openConflicts int) {
	value := 0.0
	if connected {
		value = 1
	}
	siteReplicationConnected.Set(value)
	siteReplicationConflicts.Set(float64(openConflicts))
}

// Gatherer exposes the registry for harnesses that merge it with their own.
func Gatherer() prometheus.Gatherer { return registry }
