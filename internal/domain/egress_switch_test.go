package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func switchSigner(t *testing.T) (ed25519.PrivateKey, NodeRecoverySigner) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	return key, NodeRecoverySigner{Scope: NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"},
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
}

func testObservation() EgressSwitchObservation {
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	return EgressSwitchObservation{SchemaVersion: EgressSwitchObservationVersion, TenantID: "tenant", NodeID: "node",
		NamespaceID: "root", PlanHash: strings.Repeat("a", 64), GroupID: "0123456789abcdef", Sequence: 2,
		ObservedAt: at.Format(time.RFC3339Nano), FromPosition: 0, ToPosition: 1, FromEgressID: "primary",
		ToEgressID: "backup", Reason: "candidate-down", Mode: EgressSwitchAuto,
		Evidence: EgressSwitchEvidence{FromPhase: EgressHealthDown, FromObservedAt: at, ToPhase: EgressHealthHealthy,
			ToObservedAt: at, FromFailure: EgressProbeTimedOut}}
}

func TestSwitchObservationSignatureRoundTrip(t *testing.T) {
	key, signer := switchSigner(t)
	signed, err := SignEgressSwitchObservation(testObservation(), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := signed.Verify(signer); err != nil {
		t.Fatal(err)
	}
	forged := signed
	forged.Observation.ToEgressID = "other"
	if !errors.Is(forged.Verify(signer), ErrEgressSwitch) {
		t.Fatal("altered observation verified")
	}
	_, otherSigner := switchSigner(t)
	unsigned := signed
	unsigned.Signature = ""
	if !errors.Is(unsigned.Verify(otherSigner), ErrEgressSwitch) {
		t.Fatal("unsigned observation verified")
	}
}

func TestSwitchObservationRefusesImpossibleTransitions(t *testing.T) {
	for _, edit := range []struct {
		name string
		do   func(*EgressSwitchObservation)
	}{
		{"missing target", func(o *EgressSwitchObservation) { o.ToEgressID = "" }},
		{"blocked with a target", func(o *EgressSwitchObservation) { o.Blocked = true }},
		{"missing evidence", func(o *EgressSwitchObservation) { o.Evidence = EgressSwitchEvidence{} }},
		{"zero sequence", func(o *EgressSwitchObservation) { o.Sequence = 0 }},
		{"unknown mode", func(o *EgressSwitchObservation) { o.Mode = "always" }},
		{"bad group", func(o *EgressSwitchObservation) { o.GroupID = "not-a-group" }},
		{"bad plan hash", func(o *EgressSwitchObservation) { o.PlanHash = "short" }},
	} {
		t.Run(edit.name, func(t *testing.T) {
			observation := testObservation()
			edit.do(&observation)
			if _, err := SignEgressSwitchObservation(observation, ed25519.NewKeyFromSeed(make([]byte, 32))); !errors.Is(err, ErrEgressSwitch) {
				t.Fatalf("invalid observation signed: %v", err)
			}
		})
	}
	blocked := testObservation()
	blocked.Blocked, blocked.ToEgressID, blocked.ToPosition = true, "", 0
	if _, err := SignEgressSwitchObservation(blocked, ed25519.NewKeyFromSeed(make([]byte, 32))); err != nil {
		t.Fatalf("managed block observation refused: %v", err)
	}
}

func TestSwitchAlertSignatureRoundTrip(t *testing.T) {
	key, signer := switchSigner(t)
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	alert := EgressSwitchAlert{SchemaVersion: EgressSwitchAlertVersion, TenantID: "tenant", NodeID: "node",
		NamespaceID: "root", PlanHash: strings.Repeat("a", 64), GroupID: "0123456789abcdef", Sequence: 3,
		ObservedAt: at.Format(time.RFC3339Nano), Kind: EgressSwitchFixedFault, Position: 0, EgressID: "primary",
		Reason: "fixed mode does not switch", Evidence: testObservation().Evidence}
	signed, err := SignEgressSwitchAlert(alert, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := signed.Verify(signer); err != nil {
		t.Fatal(err)
	}
	signed.Alert.Kind = "unknown-kind"
	if !errors.Is(signed.Verify(signer), ErrEgressSwitch) {
		t.Fatal("altered alert verified")
	}
}

func TestSwitchStateBelongsToOnePublishedPlan(t *testing.T) {
	plan := strings.Repeat("a", 64)
	state := EgressSwitchState{GroupID: "0123456789abcdef", PlanHash: plan, Position: 1,
		Since: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), Sequence: 1}
	if !state.ValidFor(plan, 2) {
		t.Fatal("valid state refused")
	}
	stale := state
	stale.PlanHash = strings.Repeat("b", 64)
	if stale.ValidFor(plan, 2) {
		t.Fatal("state from another plan accepted")
	}
	state.Position = 2
	if state.ValidFor(plan, 2) {
		t.Fatal("position outside the plan accepted")
	}
	state.Position = 0
	state.Pin = &EgressSwitchPin{GroupID: state.GroupID, Position: 1, PlanHash: strings.Repeat("b", 64), IssuedAt: time.Now()}
	if state.ValidFor(plan, 2) {
		t.Fatal("pin from another plan accepted")
	}
	state.Pin = &EgressSwitchPin{GroupID: state.GroupID, Position: 1, PlanHash: plan, IssuedAt: time.Now()}
	if !state.ValidFor(plan, 2) {
		t.Fatal("pin for this plan refused")
	}
	state.Pin.GroupID = "fedcba9876543210"
	if state.ValidFor(plan, 2) {
		t.Fatal("pin for another group accepted")
	}
	state.Pin.GroupID = state.GroupID
	if !state.ValidFor(plan, 2) {
		t.Fatal("pin for this plan refused")
	}
	blocked := EgressSwitchState{GroupID: "0123456789abcdef", PlanHash: plan, Blocked: true,
		Since: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), Sequence: 2}
	if !blocked.ValidFor(plan, 2) {
		t.Fatal("blocked state refused")
	}
	// A managed block counts as a switch for the cap, so it records a time.
	blocked.SwitchTimes = []time.Time{time.Now()}
	if !blocked.ValidFor(plan, 2) {
		t.Fatal("a block's switch history was refused")
	}
	blocked.Position = 1
	if blocked.ValidFor(plan, 2) {
		t.Fatal("a block with a target position was accepted")
	}
}

func TestSwitchDirectiveBounds(t *testing.T) {
	if !DefaultEgressSwitchDirective().Valid() {
		t.Fatal("default directive refused")
	}
	for _, directive := range []EgressSwitchDirective{
		{Mode: "always", MaxSwitches: 1, SwitchWindow: time.Minute},
		{Mode: EgressSwitchAuto, MaxSwitches: 0, SwitchWindow: time.Minute},
		{Mode: EgressSwitchAuto, MaxSwitches: EgressSwitchMaxPerLimit + 1, SwitchWindow: time.Minute},
		{Mode: EgressSwitchAuto, MaxSwitches: 1, SwitchWindow: 0},
		{Mode: EgressSwitchAuto, MaxSwitches: 1, SwitchWindow: EgressSwitchMaxWindow + time.Second},
		{Mode: EgressSwitchAuto, MaxSwitches: 1, SwitchWindow: time.Minute, Cooldown: -time.Second},
	} {
		if directive.Valid() {
			t.Fatalf("invalid directive accepted: %+v", directive)
		}
	}
}

func TestEgressSwitchGroupDirectiveVerifiesAndExpires(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pin := &EgressSwitchPin{GroupID: "0123456789abcdef", Position: 1, PlanHash: strings.Repeat("a", 64), IssuedAt: now}
	directive := EgressSwitchGroupDirective{SchemaVersion: EgressSwitchDirectiveVersion, TenantID: "tenant",
		NodeID: "node", NamespaceID: "root", PlanHash: strings.Repeat("a", 64), GroupID: "0123456789abcdef",
		Directive: DefaultEgressSwitchDirective(), Pin: pin, OperationID: "op-1", Version: 1,
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}
	signed, err := SignEgressSwitchGroupDirective(directive, key)
	if err != nil {
		t.Fatal(err)
	}
	signer := NodeRecoverySigner{Scope: NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"},
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	if err := signed.Verify(signer); err != nil {
		t.Fatalf("a valid directive was refused: %v", err)
	}
	if !directive.ValidAt(now) || directive.ValidAt(now.Add(2*time.Minute)) {
		t.Fatal("the directive window was not enforced")
	}
	// A tampered directive is refused.
	tampered := signed
	tampered.Directive.GroupID = "fedcba9876543210"
	if err := tampered.Verify(signer); err == nil {
		t.Fatal("a tampered directive was accepted")
	}
	// A clear directive must not carry a pin; a stale one is invalid.
	revoke := directive
	revoke.Clear, revoke.Pin = true, nil
	if !revoke.Valid() {
		t.Fatal("a revocation was refused")
	}
	revoke.Pin = pin
	if revoke.Valid() {
		t.Fatal("a revocation with a pin was accepted")
	}
}

// D2: an observation is an absolute state. It carries this group's own
// monotonic sequence and a gap marker, never a chained from/to that a lost
// record could break.
func TestSwitchObservationIsAnAbsoluteState(t *testing.T) {
	at := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	observation := EgressSwitchObservation{SchemaVersion: EgressSwitchObservationVersion,
		TenantID: "tenant", NodeID: "node", NamespaceID: "root", PlanHash: strings.Repeat("a", 64),
		GroupID: "0123456789abcdef", Sequence: 7, ObservedAt: at.Format(time.RFC3339Nano),
		ToPosition: 1, ToEgressID: "backup", Gap: true, Reason: "candidate-down", Mode: EgressSwitchAuto,
		Evidence: EgressSwitchEvidence{FromPhase: EgressHealthHealthy, FromObservedAt: at,
			ToPhase: EgressHealthHealthy, ToObservedAt: at}}
	if !observation.valid() {
		t.Fatal("an absolute observation without a source egress was refused")
	}
	if _, err := SignEgressSwitchObservation(observation, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))); err != nil {
		t.Fatalf("an absolute observation could not be signed: %v", err)
	}
	// Blocked is an absolute state too: no egress, no position.
	blocked := observation
	blocked.Blocked, blocked.ToEgressID, blocked.ToPosition = true, "", 0
	if !blocked.valid() {
		t.Fatal("a blocked observation was refused")
	}
}

// D5: alert conditions form a set. Entering one must not clear another, and
// leaving one must not suppress the rest.
func TestSwitchStateAlertConditionsAreIndependent(t *testing.T) {
	state := EgressSwitchState{GroupID: "0123456789abcdef", PlanHash: strings.Repeat("a", 64),
		Since: time.Now(), Sequence: 1}
	state.SetAlert(EgressSwitchFixedFault, true)
	state.SetAlert(EgressSwitchRateLimited, true)
	if !state.InAlert(EgressSwitchFixedFault) || !state.InAlert(EgressSwitchRateLimited) {
		t.Fatalf("one condition cleared another: %+v", state.AlertKinds)
	}
	state.SetAlert(EgressSwitchFixedFault, false)
	if state.InAlert(EgressSwitchFixedFault) || !state.InAlert(EgressSwitchRateLimited) {
		t.Fatalf("clearing one condition removed the rest: %+v", state.AlertKinds)
	}
	// The set stays deterministic so a persisted state is stable.
	state.SetAlert(EgressSwitchPinnedFault, true)
	again := EgressSwitchState{GroupID: state.GroupID, PlanHash: state.PlanHash, Since: state.Since, Sequence: 1}
	again.SetAlert(EgressSwitchPinnedFault, true)
	again.SetAlert(EgressSwitchRateLimited, true)
	if len(state.AlertKinds) != len(again.AlertKinds) || state.AlertKinds[0] != again.AlertKinds[0] {
		t.Fatalf("the condition order is not stable: %+v %+v", state.AlertKinds, again.AlertKinds)
	}
}

// N9: a managed block may keep the operator's pin: it is the choice to resume
// when a candidate returns.
func TestSwitchStateBlockMayKeepAPin(t *testing.T) {
	plan := strings.Repeat("a", 64)
	state := EgressSwitchState{GroupID: "0123456789abcdef", PlanHash: plan, Blocked: true, Since: time.Now(), Sequence: 2,
		Pin: &EgressSwitchPin{GroupID: "0123456789abcdef", Position: 1, PlanHash: plan, IssuedAt: time.Now()}}
	if !state.ValidFor(plan, 2) {
		t.Fatal("a block with a recorded pin was refused")
	}
	state.Pin.Position = 5
	if state.ValidFor(plan, 2) {
		t.Fatal("a block with an out-of-range pin was accepted")
	}
}

// D7: a directive version must strictly increase; zero is never a version.
func TestSwitchDirectiveVersionIsRequired(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	directive := EgressSwitchGroupDirective{SchemaVersion: EgressSwitchDirectiveVersion, TenantID: "tenant",
		NodeID: "node", NamespaceID: "root", PlanHash: strings.Repeat("a", 64), GroupID: "0123456789abcdef",
		Directive: DefaultEgressSwitchDirective(), OperationID: "op-1",
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339)}
	if directive.Valid() {
		t.Fatal("a directive without a version was accepted")
	}
	directive.Version = 1
	if !directive.Valid() {
		t.Fatal("a versioned directive was refused")
	}
}
