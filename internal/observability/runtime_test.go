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
