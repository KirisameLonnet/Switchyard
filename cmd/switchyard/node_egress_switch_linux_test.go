//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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
		"scope":              map[string]string{"tenantId": "tenant", "nodeId": "router", "namespaceId": "root"},
		"planHash":           strings.Repeat("a", 64),
		"interval":           int64(time.Second),
		"probeMark":          0x03000000,
		"egressMark":         0x01000000,
		"journalDirectory":   "/var/lib/switchyard",
		"signingKey":         "/etc/switchyard/egress.key",
		"authorityPublicKey": egressSwitchTestAuthorityKey(),
		"probes":             []map[string]any{{"egressId": "primary"}},
	}
}

// egressSwitchTestAuthorityKey is a fixed control plane directive key.
func egressSwitchTestAuthorityKey() string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, ed25519.PublicKeySize))
}

func TestEgressSwitchConfigAcceptsSiteAndPin(t *testing.T) {
	config := egressSwitchConfigFixture()
	config["directives"] = map[string]any{"0123456789abcdef": map[string]any{
		"mode": "fixed", "maxSwitches": 4, "switchWindow": int64(time.Hour), "cooldown": 0}}
	config["pins"] = []map[string]any{{"groupId": "0123456789abcdef", "position": 1,
		"planHash": strings.Repeat("a", 64), "issuedAt": "2026-12-10T00:00:00Z"}}
	var parsed nodeEgressSwitchConfig
	if !readNodeEgressSwitchConfig(writeEgressSwitchConfig(t, config), &parsed) {
		t.Fatal("a valid per-group directive and pin were refused")
	}
	if parsed.Directives["0123456789abcdef"].Mode != domain.EgressSwitchFixed || len(parsed.Pins) != 1 ||
		parsed.Pins[0].Position != 1 {
		t.Fatalf("the per-group policy was not parsed: %+v", parsed)
	}
	// No directive at all is the shipped automatic default, not an error.
	delete(config, "directives")
	delete(config, "pins")
	if !readNodeEgressSwitchConfig(writeEgressSwitchConfig(t, config), &parsed) {
		t.Fatal("an omitted directive was refused")
	}
}

func TestEgressSwitchConfigRefusesUnusablePolicy(t *testing.T) {
	cases := map[string]func(map[string]any){
		"zero window": func(c map[string]any) {
			c["directives"] = map[string]any{"0123456789abcdef": map[string]any{
				"mode": "auto", "maxSwitches": 4, "switchWindow": 0, "cooldown": 0}}
		},
		"unknown mode": func(c map[string]any) {
			c["directives"] = map[string]any{"0123456789abcdef": map[string]any{
				"mode": "always", "maxSwitches": 4, "switchWindow": int64(time.Hour), "cooldown": 0}}
		},
		"unknown site default": func(c map[string]any) { c["defaultMode"] = "always" },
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

func TestEgressDirectivesFillUnsetGroupsFromTheSiteDefault(t *testing.T) {
	program := domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{
		{ID: "0123456789abcdef", Family: domain.PathIPv4, Initial: 0},
		{ID: "fedcba9876543210", Family: domain.PathIPv4, Initial: 0},
	}}
	fixed := domain.EgressSwitchDirective{Mode: domain.EgressSwitchFixed, MaxSwitches: 4,
		SwitchWindow: time.Hour, Cooldown: 0}
	watch := nodeEgressSwitchWatch{program: program, config: nodeEgressSwitchConfig{
		DefaultMode: domain.EgressSwitchAuto,
		Directives:  map[string]domain.EgressSwitchDirective{"0123456789abcdef": fixed},
	}}
	directives := watch.directives()
	if directives["0123456789abcdef"].Mode != domain.EgressSwitchFixed {
		t.Fatalf("the configured group lost its policy: %+v", directives["0123456789abcdef"])
	}
	// An unset group uses the site default, and every entry is valid, so the
	// engine can never reject the round because a policy was omitted.
	if got := directives["fedcba9876543210"]; got.Mode != domain.EgressSwitchAuto || !got.Valid() {
		t.Fatalf("the unset group did not get a valid site default: %+v", got)
	}
	// A zero entry is "not configured", not a policy.
	watch.config.Directives = map[string]domain.EgressSwitchDirective{"0123456789abcdef": {}}
	if got := watch.directives()["0123456789abcdef"]; !got.Valid() {
		t.Fatalf("a zero directive was passed through: %+v", got)
	}
}

// A signed control plane directive wins over the offline configuration, and a
// revocation clears an offline pin.
func TestEgressIssuedDirectivesOverrideTheOfflineFallback(t *testing.T) {
	group := "0123456789abcdef"
	issued := domain.EgressSwitchGroupDirective{GroupID: group, Directive: domain.EgressSwitchDirective{
		Mode: domain.EgressSwitchFixed, MaxSwitches: 2, SwitchWindow: time.Hour, Cooldown: 0}}
	watch := nodeEgressSwitchWatch{
		program: domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{{ID: group}}},
		config: nodeEgressSwitchConfig{
			DefaultMode: domain.EgressSwitchAuto,
			Directives: map[string]domain.EgressSwitchDirective{group: {Mode: domain.EgressSwitchAuto,
				MaxSwitches: 4, SwitchWindow: time.Minute, Cooldown: 0}},
			Pins: []domain.EgressSwitchPin{{GroupID: group, Position: 0}},
		},
		issued: map[string]domain.EgressSwitchGroupDirective{group: issued},
	}
	if got := watch.directives()[group]; got.Mode != domain.EgressSwitchFixed || got.MaxSwitches != 2 {
		t.Fatalf("the issued directive did not win: %+v", got)
	}
	if pins := watch.pins(); len(pins) != 0 {
		t.Fatalf("the offline pin survived a revoking directive: %+v", pins)
	}
	// Without an issued directive the offline fallback applies.
	watch.issued = nil
	if got := watch.directives()[group]; got.Mode != domain.EgressSwitchAuto || got.MaxSwitches != 4 {
		t.Fatalf("the offline fallback was lost: %+v", got)
	}
	if pins := watch.pins(); len(pins) != 1 {
		t.Fatalf("the offline fallback pin was lost: %+v", pins)
	}
}

func TestEgressSwitchDeliverySeparatesRejectionFromRetry(t *testing.T) {
	// A failed precondition means the control plane proved the record
	// unacceptable: it must be retired, not retried forever.
	if err := egressSwitchDeliveryError(status.Error(codes.FailedPrecondition, "bad")); !errors.Is(err, agent.ErrEgressSwitchRejected) {
		t.Fatalf("a refused record was treated as retryable: %v", err)
	}
	if err := egressSwitchDeliveryError(status.Error(codes.InvalidArgument, "bad")); !errors.Is(err, agent.ErrEgressSwitchRejected) {
		t.Fatalf("an invalid record was treated as retryable: %v", err)
	}
	for _, code := range []codes.Code{codes.Unavailable, codes.DeadlineExceeded, codes.Internal} {
		if err := egressSwitchDeliveryError(status.Error(code, "later")); errors.Is(err, agent.ErrEgressSwitchRejected) {
			t.Fatalf("%v was treated as a rejection", code)
		}
	}
	if egressSwitchDeliveryError(nil) != nil {
		t.Fatal("success reported an error")
	}
}

func TestEgressSwitchBackoffDoublesAndCaps(t *testing.T) {
	interval := 10 * time.Second
	delay := interval
	for _, want := range []time.Duration{20 * time.Second, 40 * time.Second, 60 * time.Second, 60 * time.Second} {
		delay = nextEgressSwitchBackoff(delay, interval)
		if delay != want {
			t.Fatalf("backoff = %s, want %s", delay, want)
		}
	}
}

// N9: an offline pin for a group this version does not publish is reported
// once, not silently ignored and not repeated every round.
func TestEgressPinsReportUnknownGroupsOnce(t *testing.T) {
	var out bytes.Buffer
	watch := nodeEgressSwitchWatch{
		program: domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{{ID: "0123456789abcdef"}}},
		config: nodeEgressSwitchConfig{Pins: []domain.EgressSwitchPin{
			{GroupID: "0123456789abcdef", Position: 1},
			{GroupID: "fedcba9876543210", Position: 1},
		}},
		out: json.NewEncoder(&out),
	}
	pins := watch.pins()
	if len(pins) != 1 || pins["0123456789abcdef"].Position != 1 {
		t.Fatalf("the published group's pin was lost: %+v", pins)
	}
	// A second round does not repeat the report.
	_ = watch.pins()
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "pin-unknown-group") ||
		!strings.Contains(lines[0], "fedcba9876543210") {
		t.Fatalf("the unknown pin was not reported once: %q", out.String())
	}
}
