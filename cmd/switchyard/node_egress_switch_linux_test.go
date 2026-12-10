//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"switchyard/internal/agent"
	"switchyard/internal/domain"
	"switchyard/internal/egresshealth"
	"switchyard/internal/observability"
)

func writeEgressSwitchConfig(t *testing.T, config map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "egress-switch.json")
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func egressSwitchConfigFixture() map[string]any {
	return map[string]any{
		"scope":            map[string]string{"tenantId": "tenant", "nodeId": "router", "namespaceId": "root"},
		"planHash":         strings.Repeat("a", 64),
		"interval":         int64(time.Second),
		"probeMark":        0x03000000,
		"egressMark":       0x01000000,
		"journalDirectory": "/var/lib/switchyard",
		"signingKey":       "/etc/switchyard/egress.key",
		"probes":           []map[string]any{{"egressId": "primary"}},
	}
}

func TestEgressSwitchConfigAcceptsSiteAndPin(t *testing.T) {
	config := egressSwitchConfigFixture()
	config["directive"] = map[string]any{"mode": "fixed", "maxSwitches": 4, "switchWindow": int64(time.Hour), "cooldown": 0}
	config["pins"] = []map[string]any{{"groupId": "0123456789abcdef", "position": 1,
		"planHash": strings.Repeat("a", 64), "issuedAt": "2026-12-10T00:00:00Z"}}
	var parsed nodeEgressSwitchConfig
	if !readNodeEgressSwitchConfig(writeEgressSwitchConfig(t, config), &parsed) {
		t.Fatal("a valid site directive and pin were refused")
	}
	if parsed.Directive.Mode != domain.EgressSwitchFixed || len(parsed.Pins) != 1 || parsed.Pins[0].Position != 1 {
		t.Fatalf("the site policy was not parsed: %+v", parsed)
	}
	// The shipped automatic default needs no directive at all.
	delete(config, "directive")
	delete(config, "pins")
	if !readNodeEgressSwitchConfig(writeEgressSwitchConfig(t, config), &parsed) {
		t.Fatal("an omitted directive was refused")
	}
}

func TestEgressSwitchConfigRefusesUnusablePolicy(t *testing.T) {
	cases := map[string]func(map[string]any){
		"zero window": func(c map[string]any) {
			c["directive"] = map[string]any{"mode": "auto", "maxSwitches": 4, "switchWindow": 0, "cooldown": 0}
		},
		"unknown mode": func(c map[string]any) {
			c["directive"] = map[string]any{"mode": "always", "maxSwitches": 4, "switchWindow": int64(time.Hour), "cooldown": 0}
		},
		"pin from another plan": func(c map[string]any) {
			c["pins"] = []map[string]any{{"groupId": "0123456789abcdef", "position": 1,
				"planHash": strings.Repeat("b", 64), "issuedAt": "2026-12-10T00:00:00Z"}}
		},
		"pin without group": func(c map[string]any) {
			c["pins"] = []map[string]any{{"position": 1, "planHash": strings.Repeat("a", 64),
				"issuedAt": "2026-12-10T00:00:00Z"}}
		},
		"probe reuses the egress mark": func(c map[string]any) { c["probeMark"] = 0x01000000 },
	}
	for name, mutate := range cases {
		config := egressSwitchConfigFixture()
		mutate(config)
		var parsed nodeEgressSwitchConfig
		if readNodeEgressSwitchConfig(writeEgressSwitchConfig(t, config), &parsed) {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func TestEgressProbePublishesHealthAndLastSuccess(t *testing.T) {
	tenant := "metric-tenant"
	machine := egresshealth.New()
	now := time.Now().UTC()
	config := domain.DefaultEgressProbeConfig()
	// One failure declares the fault, so the phase move is observable here; the
	// shipped threshold of three is covered by the health machine's own tests.
	config.Target, config.Port = netip.MustParseAddr("198.51.100.1"), 443
	config.FailureThreshold, config.RecoverySuccesses = 1, 1
	if err := machine.Register("metric-egress", config, now); err != nil {
		t.Fatal(err)
	}
	// A probe publishes the current phase, the phase start the suspect-stall
	// rule reads, and the last success the stale rule reads.
	set := egressProbeSet{probes: map[string]egressRunner{"metric-egress": probeFunc(func(context.Context, time.Time) (domain.EgressProbeResult, error) {
		return domain.EgressProbeResult{ObservedAt: now, CarrierUp: true, Reachable: true, Latency: time.Millisecond}, nil
	})}}
	set.probe(t.Context(), tenant, machine, now)
	body := scrapeMetrics(t)
	for _, want := range []string{
		`switchyard_egress_health_state{egress_id="metric-egress",phase="healthy",tenant="metric-tenant"} 1`,
		`switchyard_egress_probe_last_success_timestamp_seconds{egress_id="metric-egress",tenant="metric-tenant"}`,
		`switchyard_egress_phase_since_timestamp_seconds{egress_id="metric-egress",phase="healthy",tenant="metric-tenant"}`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics lack %q:\n%s", want, body)
		}
	}
	// A failed probe keeps the previous success visible instead of
	// publishing a fresh timestamp that would hide a stalled probe, and moves
	// the phase to down.
	set = egressProbeSet{probes: map[string]egressRunner{"metric-egress": probeFunc(func(context.Context, time.Time) (domain.EgressProbeResult, error) {
		return domain.EgressProbeResult{ObservedAt: now.Add(time.Minute), CarrierUp: true, Reachable: false,
			Failure: domain.EgressProbeTimedOut}, nil
	})}}
	set.probe(t.Context(), tenant, machine, now.Add(time.Minute))
	body = scrapeMetrics(t)
	if !strings.Contains(body, `switchyard_egress_health_state{egress_id="metric-egress",phase="down",tenant="metric-tenant"} 1`) {
		t.Fatalf("the failed phase was not published:\n%s", body)
	}
	if strings.Contains(body, `switchyard_egress_health_state{egress_id="metric-egress",phase="suspect"`) {
		t.Fatal("a stale suspect phase survived the fault")
	}
}

type probeFunc func(context.Context, time.Time) (domain.EgressProbeResult, error)

func (f probeFunc) Run(ctx context.Context, at time.Time) (domain.EgressProbeResult, error) {
	return f(ctx, at)
}

func scrapeMetrics(t *testing.T) string {
	t.Helper()
	recorder := httptest.NewRecorder()
	observability.Metrics().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	return recorder.Body.String()
}

func TestEgressSwitchPublishesOneCandidateSwitch(t *testing.T) {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	dataplane := &recordingDataplane{}
	engine := agent.EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: "metric-tenant", NodeID: "router",
		NamespaceID: "root", Key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), Dataplane: dataplane}
	engine.Observe = func(o domain.EgressSwitchObservation) {
		if o.Blocked {
			return
		}
		observability.ObserveEgressSwitch("metric-tenant", o.ToEgressID, o.FromEgressID, o.ToEgressID)
	}
	program := domain.LinuxRoutedProgram{NodeID: "router", NamespaceID: "root", NFTVersion: "1.1.7",
		Selectors: []domain.LinuxSelectorGroup{{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 0,
			Candidates: []domain.LinuxSelectorCandidate{
				{Position: 0, EgressID: "metric-a", LeaseID: "metric-a", Interface: "lo", Gateway: netip.MustParseAddr("192.0.2.1"), Mark: 0x01000000, Mask: 0xff000000, Table: 4001},
				{Position: 1, EgressID: "metric-b", LeaseID: "metric-b", Interface: "lo", Gateway: netip.MustParseAddr("192.0.2.2"), Mark: 0x02000000, Mask: 0xff000000, Table: 4002},
			}}}}
	health := map[string]domain.EgressHealthState{
		"metric-a": {EgressID: "metric-a", Phase: domain.EgressHealthDown, ChangedAt: at,
			LastResult: domain.EgressProbeResult{ObservedAt: at, CarrierUp: true, Failure: domain.EgressProbeTimedOut}},
		"metric-b": {EgressID: "metric-b", Phase: domain.EgressHealthHealthy, ChangedAt: at,
			LastResult: domain.EgressProbeResult{ObservedAt: at, CarrierUp: true, Reachable: true, Latency: time.Millisecond}},
	}
	if _, _, err := engine.Reconcile(t.Context(), strings.Repeat("a", 64), program, nil, nil, health, at); err != nil {
		t.Fatal(err)
	}
	if body := scrapeMetrics(t); !strings.Contains(body,
		`switchyard_egress_switch_total{egress_id="metric-b",from="metric-a",tenant="metric-tenant",to="metric-b"} 1`) {
		t.Fatalf("the switch was not counted:\n%s", body)
	}
	// A managed block has no target egress, so it is not a candidate switch.
	health["metric-b"] = domain.EgressHealthState{EgressID: "metric-b", Phase: domain.EgressHealthDown,
		ChangedAt: at.Add(time.Minute), LastResult: domain.EgressProbeResult{ObservedAt: at.Add(time.Minute),
			CarrierUp: true, Failure: domain.EgressProbeTimedOut}}
	if _, _, err := engine.Reconcile(t.Context(), strings.Repeat("a", 64), program, nil, nil, health, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if body := scrapeMetrics(t); strings.Contains(body, `to="metric-b"} 2`) {
		t.Fatal("a managed block was counted as a candidate switch")
	}
}

type recordingDataplane struct{}

func (recordingDataplane) Select(context.Context, string, domain.SelectorPosition) error  { return nil }
func (recordingDataplane) Restore(context.Context, string, domain.SelectorPosition) error { return nil }
func (recordingDataplane) Block(context.Context, string) error                            { return nil }
