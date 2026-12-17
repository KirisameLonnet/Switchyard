package observability

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCertificateExpiryMetricExportsConfiguredExpiry(t *testing.T) {
	notAfter := time.Unix(1234567890, 0)
	CertificateExpiry("test_kind", "test_subject", notAfter)
	recorder := httptest.NewRecorder()
	Metrics().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	prefix := `switchyard_certificate_expiry_timestamp_seconds{kind="test_kind",subject="test_subject"}`
	for _, line := range strings.Split(recorder.Body.String(), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line)
		value, err := strconv.ParseFloat(fields[1], 64)
		if err != nil || int64(value) != notAfter.Unix() {
			t.Fatalf("certificate expiry = %q, want %d", line, notAfter.Unix())
		}
		return
	}
	t.Fatalf("certificate expiry metric %q is missing", prefix)
}

// Every counter an alert evaluates with increase() must be exported at 0 before
// its first event, or Prometheus never sees the first increase.
func TestAlertedEventsAreExportedAtZeroBeforeTheirFirstEvent(t *testing.T) {
	recorder := httptest.NewRecorder()
	Metrics().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	body := recorder.Body.String()
	for _, e := range alertedEvents {
		line := `switchyard_events_total{component="` + e[0] + `",event="` + e[1] + `"} `
		if !strings.Contains(body, line) {
			t.Errorf("event counter %s/%s is not exported at startup", e[0], e[1])
		}
	}
}
