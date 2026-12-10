package agent

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"switchyard/internal/observability"
)

func TestExternalConflictEmitsBoundedEventMetric(t *testing.T) {
	recordExternalConflict()
	recorder := httptest.NewRecorder()
	observability.Metrics().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	prefix := `switchyard_events_total{component="agent",event="external_conflict"}`
	for _, line := range strings.Split(recorder.Body.String(), "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line)
		value, err := strconv.ParseFloat(fields[1], 64)
		if err != nil || value < 1 {
			t.Fatalf("external conflict event = %q", line)
		}
		return
	}
	t.Fatalf("external conflict event %q is missing", prefix)
}
