package observability

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func scrape(t *testing.T) string {
	t.Helper()
	recorder := httptest.NewRecorder()
	Metrics().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	return recorder.Body.String()
}

func metricValue(t *testing.T, body, prefix string) (string, bool) {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("metric line %q is malformed", line)
		}
		return fields[1], true
	}
	return "", false
}

func TestEgressHealthMetricKeepsOnlyTheCurrentPhase(t *testing.T) {
	ObserveEgressHealth("tenant-a", domain.EgressHealthState{EgressID: "egress-a", Phase: domain.EgressHealthHealthy, ChangedAt: time.Unix(100, 0)})
	body := scrape(t)
	healthy := `switchyard_egress_health_state{egress_id="egress-a",phase="healthy",tenant="tenant-a"}`
	if value, ok := metricValue(t, body, healthy); !ok || value != "1" {
		t.Fatalf("healthy phase = %q %v", value, ok)
	}
	ObserveEgressHealth("tenant-a", domain.EgressHealthState{EgressID: "egress-a", Phase: domain.EgressHealthDown, ChangedAt: time.Unix(200, 0)})
	body = scrape(t)
	if _, ok := metricValue(t, body, healthy); ok {
		t.Fatal("a stale healthy phase survived a down transition")
	}
	if value, ok := metricValue(t, body, `switchyard_egress_health_state{egress_id="egress-a",phase="down",tenant="tenant-a"}`); !ok || value != "1" {
		t.Fatalf("down phase = %q %v", value, ok)
	}
}

func TestEgressSwitchCountsOnlyCandidateSwitches(t *testing.T) {
	ObserveEgressSwitch("tenant-a", "egress-a", domain.EgressHealthHealthy, domain.EgressHealthDown)
	ObserveEgressSwitch("tenant-a", "egress-a", domain.EgressHealthHealthy, domain.EgressHealthDown)
	ObserveEgressSwitch("tenant-a", "egress-a", "", domain.EgressHealthDown)
	body := scrape(t)
	if value, ok := metricValue(t, body, `switchyard_egress_switch_total{egress_id="egress-a",from="healthy",tenant="tenant-a",to="down"}`); !ok || value != "2" {
		t.Fatalf("switch count = %q %v", value, ok)
	}
}

func TestEgressProbeMetricKeepsLastSuccessOnFailure(t *testing.T) {
	ObserveEgressProbe("tenant-a", "egress-a", domain.EgressProbeResult{ObservedAt: time.Unix(1000, 0), CarrierUp: true, Reachable: true})
	ObserveEgressProbe("tenant-a", "egress-a", domain.EgressProbeResult{ObservedAt: time.Unix(2000, 0), CarrierUp: true, Reachable: false, Failure: "timed-out"})
	body := scrape(t)
	if value, ok := metricValue(t, body, `switchyard_egress_probe_last_success_timestamp_seconds{egress_id="egress-a",tenant="tenant-a"}`); !ok || value != "1000" {
		t.Fatalf("probe success = %q %v", value, ok)
	}
}
