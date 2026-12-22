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
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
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
	// OpenWrt policy mode allows an empty planHash (without offline pins) so
	// node-egress-switch-watch follows the currently confirmed fw4 journal.
	config["openWrtPolicy"] = true
	config["planHash"] = ""
	var openWrtParsed nodeEgressSwitchConfig
	if !readNodeEgressSwitchConfig(writeEgressSwitchConfig(t, config), &openWrtParsed) {
		t.Fatal("openWrtPolicy with empty planHash was refused")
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
		"openwrt with linux executor": func(c map[string]any) {
			c["openWrtPolicy"] = true
			c["routedExecutor"] = map[string]any{"journalDirectory": "/var/lib/switchyard/node-journal"}
		},
		"nftPath without openwrt": func(c map[string]any) { c["nftPath"] = "/usr/sbin/nft" },
		"empty planHash without openwrt": func(c map[string]any) {
			c["planHash"] = ""
		},
		"empty planHash with offline pin": func(c map[string]any) {
			c["openWrtPolicy"] = true
			c["planHash"] = ""
			c["pins"] = []map[string]any{{"groupId": "0123456789abcdef", "position": 1,
				"planHash": "", "issuedAt": "2026-12-10T00:00:00Z"}}
		},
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
	directives, _ := watch.directiveInputs(time.Now())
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
	directives, _ = watch.directiveInputs(time.Now())
	if got := directives["0123456789abcdef"]; !got.Valid() {
		t.Fatalf("a zero directive was passed through: %+v", got)
	}
}

// A signed control plane directive wins over the offline configuration, and a
// revocation clears an offline pin.
func TestEgressIssuedDirectivesOverrideTheOfflineFallback(t *testing.T) {
	group := "0123456789abcdef"
	now := time.Now().UTC()
	issued := domain.EgressSwitchGroupDirective{SchemaVersion: domain.EgressSwitchDirectiveVersion,
		TenantID: "tenant", NodeID: "node", NamespaceID: "root", PlanHash: strings.Repeat("a", 64),
		GroupID: group, Version: 1, OperationID: "release", Clear: true,
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano),
		Directive: domain.EgressSwitchDirective{Mode: domain.EgressSwitchFixed, MaxSwitches: 2, SwitchWindow: time.Hour}}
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
	directives, pins := watch.directiveInputs(now)
	if got := directives[group]; got.Mode != domain.EgressSwitchFixed || got.MaxSwitches != 2 {
		t.Fatalf("the issued directive did not win: %+v", got)
	}
	if len(pins) != 0 {
		t.Fatalf("the offline pin survived a revoking directive: %+v", pins)
	}
	// Without an issued directive the offline fallback applies.
	watch.issued = nil
	directives, pins = watch.directiveInputs(now)
	if got := directives[group]; got.Mode != domain.EgressSwitchAuto || got.MaxSwitches != 4 {
		t.Fatalf("the offline fallback was lost: %+v", got)
	}
	if len(pins) != 1 {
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
	_, pins := watch.directiveInputs(time.Now())
	if len(pins) != 1 || pins["0123456789abcdef"].Position != 1 {
		t.Fatalf("the published group's pin was lost: %+v", pins)
	}
	// A second round does not repeat the report.
	watch.directiveInputs(time.Now())
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "pin-unknown-group") ||
		!strings.Contains(lines[0], "fedcba9876543210") {
		t.Fatalf("the unknown pin was not reported once: %q", out.String())
	}
}

func TestEgressPinExpiryRestoresGroupDefaultsOnNextRound(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	group := "0123456789abcdef"
	plan := strings.Repeat("a", 64)
	defaults := domain.DefaultEgressSwitchDirective()
	defaults.MaxSwitches = 4
	command := domain.EgressSwitchGroupDirective{SchemaVersion: domain.EgressSwitchDirectiveVersion,
		TenantID: "tenant", NodeID: "node", NamespaceID: "root", PlanHash: plan,
		GroupID: group, Version: 1, OperationID: "pin",
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano),
		Pin:       &domain.EgressSwitchPin{GroupID: group, PlanHash: plan, Position: 1, IssuedAt: now},
		Directive: domain.EgressSwitchDirective{Mode: domain.EgressSwitchFixed, MaxSwitches: 2, SwitchWindow: time.Hour}}
	watch := nodeEgressSwitchWatch{
		program: domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{{ID: group}}},
		issued:  map[string]domain.EgressSwitchGroupDirective{group: command},
		config: nodeEgressSwitchConfig{Directives: map[string]domain.EgressSwitchDirective{group: defaults},
			Pins: []domain.EgressSwitchPin{{GroupID: group, Position: 0}}},
	}
	directives, pins := watch.directiveInputs(now.Add(time.Hour - time.Second))
	if directives[group] != command.Directive || pins[group] != *command.Pin {
		t.Fatalf("live instruction: policy=%+v pin=%+v", directives[group], pins[group])
	}
	directives, pins = watch.directiveInputs(now.Add(time.Hour))
	if directives[group] != defaults || len(pins) != 0 {
		t.Fatalf("expiry did not restore defaults and release pin: policy=%+v pins=%+v", directives[group], pins)
	}
}

type failingGroupDataplane struct {
	recordingDataplane
	failures    int
	failedGroup string
	switched    map[string]domain.SelectorPosition
}

func (d *failingGroupDataplane) Select(_ context.Context, group string, position domain.SelectorPosition) error {
	if group == d.failedGroup {
		d.failures++
		return errors.New("injected apply failure")
	}
	d.switched[group] = position
	return nil
}

func TestEgressWatchBacksOffOnlyTheFailingGroup(t *testing.T) {
	const first, second = "0123456789abcdef", "fedcba9876543210"
	plan := strings.Repeat("a", 64)
	program := domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{
		{ID: first, Candidates: []domain.LinuxSelectorCandidate{{EgressID: "first"}, {Position: 1, EgressID: "backup"}}},
		{ID: second, Candidates: []domain.LinuxSelectorCandidate{{EgressID: "second"}, {Position: 1, EgressID: "backup"}}},
	}}
	dp := &failingGroupDataplane{failedGroup: first, switched: map[string]domain.SelectorPosition{}}
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	interval := time.Second
	var out bytes.Buffer
	watch := nodeEgressSwitchWatch{program: program, out: json.NewEncoder(&out),
		config: nodeEgressSwitchConfig{PlanHash: plan, Interval: interval},
		engine: agent.EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			Key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), Dataplane: dp},
	}
	for _, round := range []struct {
		elapsed  time.Duration
		attempts int
	}{{0, 1}, {interval, 1}, {2 * interval, 2}, {3 * interval, 2}, {6 * interval, 3}} {
		now := at.Add(round.elapsed)
		healthy := domain.EgressHealthState{Phase: domain.EgressHealthHealthy,
			LastResult: domain.EgressProbeResult{ObservedAt: now, CarrierUp: true, Reachable: true}}
		down := domain.EgressHealthState{Phase: domain.EgressHealthDown,
			LastResult: domain.EgressProbeResult{ObservedAt: now, CarrierUp: true, Failure: domain.EgressProbeTimedOut}}
		health := map[string]domain.EgressHealthState{"first": down, "second": healthy, "backup": healthy}
		if round.elapsed != 0 {
			health["second"] = down
		}
		if _, _, err := watch.reconcileRound(t.Context(), health, now); err != nil || dp.failures != round.attempts {
			t.Fatalf("elapsed %s: attempted %d times, want %d, err=%v", round.elapsed, dp.failures, round.attempts, err)
		}
		if round.elapsed == interval && dp.switched[second] != 1 {
			t.Fatal("the unrelated group missed its next scheduled round")
		}
	}
	if strings.Count(out.String(), "group-reconcile-deferred") != 3 {
		t.Fatalf("the group's failures were not reported: %s", out.String())
	}
}

type switchOutputWriter struct {
	writes  atomic.Int32
	inWrite atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (w *switchOutputWriter) Write(p []byte) (int, error) {
	if w.inWrite.Add(1) != 1 {
		w.inWrite.Add(-1)
		return 0, errors.New("overlapping encoder writes")
	}
	defer w.inWrite.Add(-1)
	if w.writes.Add(1) == 1 {
		close(w.entered)
		<-w.release
	}
	return len(p), nil
}

func TestEgressWatchSerializesConcurrentOutput(t *testing.T) {
	output := &switchOutputWriter{entered: make(chan struct{}), release: make(chan struct{})}
	watch := nodeEgressSwitchWatch{out: json.NewEncoder(output)}
	states := map[string]domain.EgressSwitchState{"0123456789abcdef": {Position: 1}}
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- watch.emit(states, 1) }()
	<-output.entered
	ready := make(chan struct{})
	go func() {
		close(ready)
		second <- watch.emit(states, 1)
	}()
	<-ready
	select {
	case err := <-second:
		close(output.release)
		<-first
		t.Fatalf("second event reached a writer still in use: %v", err)
	case <-time.After(50 * time.Millisecond):
		close(output.release)
	}
	if err := errors.Join(<-first, <-second); err != nil || output.writes.Load() != 2 {
		t.Fatalf("concurrent events were not both written: count=%d error=%v", output.writes.Load(), err)
	}
}

func TestEgressWatchReportsAlertSigningFailureAndBacksOffOnlyThatGroup(t *testing.T) {
	const first, second = "0123456789abcdef", "fedcba9876543210"
	plan := strings.Repeat("a", 64)
	program := domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{
		{ID: first, Candidates: []domain.LinuxSelectorCandidate{{EgressID: "first"}, {Position: 1, EgressID: "backup"}}},
		{ID: second, Candidates: []domain.LinuxSelectorCandidate{{EgressID: "second"}, {Position: 1, EgressID: "backup"}}},
	}}
	at := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	dp := &failingGroupDataplane{switched: map[string]domain.SelectorPosition{}}
	var out bytes.Buffer
	fixed := domain.DefaultEgressSwitchDirective()
	fixed.Mode = domain.EgressSwitchFixed
	watch := nodeEgressSwitchWatch{program: program, out: json.NewEncoder(&out),
		config: nodeEgressSwitchConfig{PlanHash: plan, Interval: time.Second,
			Directives: map[string]domain.EgressSwitchDirective{first: fixed}},
		engine: agent.EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: "tenant", NodeID: "node", NamespaceID: "root",
			Key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), Dataplane: dp},
	}
	down := domain.EgressHealthState{Phase: domain.EgressHealthDown,
		LastResult: domain.EgressProbeResult{ObservedAt: at, CarrierUp: true, Failure: domain.EgressProbeTimedOut}}
	bad := down
	bad.LastResult.ObservedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	health := map[string]domain.EgressHealthState{"first": bad, "second": down, "backup": {
		Phase: domain.EgressHealthHealthy, LastResult: domain.EgressProbeResult{ObservedAt: at, CarrierUp: true, Reachable: true}}}
	states, count, err := watch.reconcileRound(t.Context(), health, at)
	if err != nil || states[second].Position != 1 || count != 1 {
		t.Fatalf("valid group lost its switch: states=%+v count=%d err=%v", states, count, err)
	}
	if _, ok := states[first]; ok {
		t.Fatal("group persisted an alert condition whose record could not be signed")
	}
	if !strings.Contains(out.String(), "sign egress switch alert") ||
		!watch.groupRetries[first].until.Equal(at.Add(2*time.Second)) || !watch.groupRetries[second].until.IsZero() {
		t.Fatalf("signing failure lacked group report or backoff: %s", out.String())
	}
}

type switchDirectiveReceiptClient struct {
	v1.RoutedReceiptServiceClient
	claim  func(*v1.ClaimEgressSwitchDirectiveRequest) (*v1.ClaimEgressSwitchDirectiveResponse, error)
	report func(*v1.ReportEgressSwitchDirectiveRequest) (*v1.ReportEgressSwitchDirectiveResponse, error)
}

func (c switchDirectiveReceiptClient) ClaimEgressSwitchDirective(_ context.Context, in *v1.ClaimEgressSwitchDirectiveRequest, _ ...grpc.CallOption) (*v1.ClaimEgressSwitchDirectiveResponse, error) {
	return c.claim(in)
}

func (c switchDirectiveReceiptClient) ReportEgressSwitchDirective(_ context.Context, in *v1.ReportEgressSwitchDirectiveRequest, _ ...grpc.CallOption) (*v1.ReportEgressSwitchDirectiveResponse, error) {
	return c.report(in)
}

func TestEgressWatchSignsReceiptAfterPersistenceAndRetriesExactDirective(t *testing.T) {
	const group = "0123456789abcdef"
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	plan := strings.Repeat("a", 64)
	now := time.Now().UTC()
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	authorityKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	nodePublic := nodeKey.Public().(ed25519.PublicKey)
	authorityPublic := authorityKey.Public().(ed25519.PublicKey)
	engine := agent.EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: scope.TenantID, NodeID: scope.NodeID,
		NamespaceID: scope.NamespaceID, Key: nodeKey}
	directive := domain.EgressSwitchGroupDirective{SchemaVersion: domain.EgressSwitchDirectiveVersion,
		TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, GroupID: group, PlanHash: plan,
		OperationID: "pin-123", Version: 7, Directive: domain.DefaultEgressSwitchDirective(),
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano)}
	encodeDirective := func(d domain.EgressSwitchGroupDirective) []byte {
		t.Helper()
		signed, err := domain.SignEgressSwitchGroupDirective(d, authorityKey)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	original := encodeDirective(directive)
	current := original
	reports := 0
	client := switchDirectiveReceiptClient{
		claim: func(in *v1.ClaimEgressSwitchDirectiveRequest) (*v1.ClaimEgressSwitchDirectiveResponse, error) {
			if in.GetPlanHash() != plan {
				t.Fatalf("claim used plan %q", in.GetPlanHash())
			}
			return &v1.ClaimEgressSwitchDirectiveResponse{Directive: current}, nil
		},
		report: func(in *v1.ReportEgressSwitchDirectiveRequest) (*v1.ReportEgressSwitchDirectiveResponse, error) {
			reports++
			if reports <= 2 && !bytes.Equal(in.GetDirective(), original) {
				t.Fatal("receipt did not echo the original authority bytes")
			}
			stored, err := engine.LoadEgressSwitchDirectives(plan)
			if err != nil || stored[group].Version != directive.Version || reports <= 2 && stored[group].OperationID != directive.OperationID {
				t.Fatalf("reported before persistence: %+v %v", stored, err)
			}
			var wire struct {
				Receipt   json.RawMessage `json:"receipt"`
				Signature string          `json:"signature"`
			}
			if err := json.Unmarshal(in.GetReceipt(), &wire); err != nil {
				t.Fatalf("invalid receipt JSON: %v", err)
			}
			var payload domain.EgressSwitchDirectiveReceipt
			if err := json.Unmarshal(wire.Receipt, &payload); err != nil || payload.OperationID != directive.OperationID ||
				payload.GroupID != group || payload.Version != directive.Version || payload.PlanHash != plan ||
				payload.Result != map[bool]string{true: "applied", false: "stale"}[reports <= 2] ||
				(reports > 2 && payload.AcceptedVersion != directive.Version) || payload.ReceivedAt.Before(now) || payload.ReceivedAt.After(time.Now()) ||
				payload.ReceivedAt.Location() != time.UTC {
				t.Fatalf("unexpected receipt payload: %+v %v", payload, err)
			}
			signature, err := base64.RawStdEncoding.DecodeString(wire.Signature)
			message := append([]byte("switchyard.egress-switch-directive-receipt.v1\n"), wire.Receipt...)
			if err != nil || !ed25519.Verify(nodePublic, message, signature) || ed25519.Verify(authorityPublic, message, signature) {
				t.Fatal("receipt was not signed by the node with the R3 context")
			}
			if reports == 1 {
				return nil, status.Error(codes.Unavailable, "injected receipt transport failure")
			}
			return &v1.ReportEgressSwitchDirectiveResponse{}, nil
		},
	}
	var out bytes.Buffer
	watch := nodeEgressSwitchWatch{config: nodeEgressSwitchConfig{Scope: scope, PlanHash: plan,
		AuthorityPublicKey: base64.RawURLEncoding.EncodeToString(authorityPublic)},
		program: domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{{ID: group}}},
		key:     nodeKey, engine: engine, client: client, out: json.NewEncoder(&out)}
	if err := watch.claimDirective(t.Context()); status.Code(err) != codes.Unavailable {
		t.Fatalf("lost confirmation error: %v", err)
	}
	if err := watch.claimDirective(t.Context()); err != nil || reports != 2 {
		t.Fatalf("did not retry the persisted command: reports=%d err=%v", reports, err)
	}
	directive.OperationID = "different-operation"
	current = encodeDirective(directive)
	// A different command at the accepted version is not applied. The node
	// reports it stale with the version it holds, so the issuing site renumbers.
	if err := watch.claimDirective(t.Context()); err != nil || reports != 3 || !strings.Contains(out.String(), "directive-stale") {
		t.Fatalf("a different same-version command was not reported stale: reports=%d err=%v", reports, err)
	}
	if stored, err := engine.LoadEgressSwitchDirectives(plan); err != nil || stored[group].OperationID != "pin-123" {
		t.Fatalf("a stale directive replaced the accepted one: %+v %v", stored, err)
	}
}

type observedSwitchDataplane struct {
	recordingDataplane
	reads atomic.Int32
}

func (d *observedSwitchDataplane) Read(context.Context, string) (domain.SelectorPosition, bool, error) {
	d.reads.Add(1)
	return 0, true, nil
}

func TestEgressWatchKeepsReconcilingWhileReportIsBlocked(t *testing.T) {
	const group = "0123456789abcdef"
	plan := strings.Repeat("a", 64)
	at := time.Now().UTC()
	program := domain.LinuxRoutedProgram{Selectors: []domain.LinuxSelectorGroup{{ID: group,
		Candidates: []domain.LinuxSelectorCandidate{{EgressID: "first"}, {Position: 1, EgressID: "backup"}}}}}
	engine := agent.EgressSwitchEngine{JournalDirectory: t.TempDir(), TenantID: "tenant", NodeID: "node", NamespaceID: "root",
		Key: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), Dataplane: recordingDataplane{}}
	fixed := domain.DefaultEgressSwitchDirective()
	fixed.Mode = domain.EgressSwitchFixed
	if _, count, err := engine.Reconcile(t.Context(), plan, program, map[string]domain.EgressSwitchDirective{group: fixed},
		nil, map[string]domain.EgressHealthState{"first": {Phase: domain.EgressHealthDown,
			LastResult: domain.EgressProbeResult{ObservedAt: at, CarrierUp: true, Failure: domain.EgressProbeTimedOut}}}, at); err != nil || count != 1 {
		t.Fatalf("setup pending alert: count=%d err=%v", count, err)
	}
	dp := &observedSwitchDataplane{}
	engine.Dataplane = dp
	started := make(chan struct{})
	var out bytes.Buffer
	watch := nodeEgressSwitchWatch{program: program, engine: engine, out: json.NewEncoder(&out),
		config: nodeEgressSwitchConfig{PlanHash: plan, Interval: 10 * time.Millisecond},
		client: switchDirectiveReceiptClient{claim: func(*v1.ClaimEgressSwitchDirectiveRequest) (*v1.ClaimEgressSwitchDirectiveResponse, error) {
			return &v1.ClaimEgressSwitchDirectiveResponse{}, nil
		}},
		send: func(ctx context.Context, _ agent.EgressSwitchQueued) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- watch.run(ctx) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("delivery did not start")
	}
	seen := dp.reads.Load()
	for dp.reads.Load() <= seen && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if dp.reads.Load() <= seen {
		t.Error("a blocked report held up the next dataplane reconciliation")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
