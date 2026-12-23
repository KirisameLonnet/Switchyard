//go:build linux

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"switchyard/internal/dnsgate"
	"switchyard/internal/domain"
	"switchyard/internal/inventory"
	"switchyard/internal/platform/linuxroute"
	"switchyard/internal/platform/openwrt"
)

func TestDNSGateVerifierRulesDigestAndCrossBootRecord(t *testing.T) {
	expectedRules := openwrt.FW4RoutedInstallationObservation{
		ForwardDigest:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ClassifierDigest:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		DefinitionsDigest:    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
		ForwardJumpDigest:    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		ClassifierJumpDigest: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
	}
	record := openWrtPolicyRecord{
		Phase: "verified",
		// Simulate a verified policy record written during an earlier boot.
		BootID: "11111111-1111-4111-8111-111111111111",
		Permit: domain.InitialBlockPermit{OperationID: "op-1", PlanHash: "plan-1", TargetRevision: 4},
		Result: &OpenWrtRoutedResult{Rules: expectedRules},
	}

	var mode atomic.Int32
	v := &dnsGateVerifier{
		parentCtx: t.Context(),
		observe: func(context.Context, openwrt.PolicyPreparation) (openwrt.FW4RoutedInstallationObservation, error) {
			switch mode.Load() {
			case 0:
				return expectedRules, nil
			case 1:
				return openwrt.FW4RoutedInstallationObservation{}, errors.Join(openwrt.ErrChanged, openwrt.ErrObservationRace)
			default:
				changed := expectedRules
				changed.ForwardDigest = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
				return changed, nil
			}
		},
	}

	if err := v.check(t.Context(), record); err != nil {
		t.Fatalf("expected verified record with matching live rules to succeed across reboot, got %v", err)
	}
	if !v.isValid() {
		t.Fatal("expected verifier cache to be valid after successful observation")
	}

	// Transient double-read race keeps the fresh cache alive.
	mode.Store(1)
	if err := v.refresh(t.Context(), record, true); !errors.Is(err, openwrt.ErrChanged) {
		t.Fatalf("expected ErrChanged on transient race, got %v", err)
	}
	if !v.isValid() {
		t.Fatal("expected transient ErrChanged not to invalidate a fresh verification")
	}

	// Live rules digest mismatch must immediately fail closed.
	mode.Store(2)
	if err := v.refresh(t.Context(), record, true); !errors.Is(err, openwrt.ErrFW4RoutedReadback) {
		t.Fatalf("expected ErrFW4RoutedReadback on mismatched rules digest, got %v", err)
	}
	if v.isValid() {
		t.Fatal("expected rules digest mismatch to fail closed immediately")
	}
}

func TestDNSGateVerifierGraceCoversOnlyObservationRaces(t *testing.T) {
	record := openWrtPolicyRecord{Phase: "verified", BootID: "boot", Result: &OpenWrtRoutedResult{}}
	for name, test := range map[string]struct {
		err   error
		grace bool
	}{
		"race":            {openwrt.ErrObservationRace, true},
		"wrapped race":    {fmt.Errorf("installed routing evidence: %w", errors.Join(openwrt.ErrChanged, openwrt.ErrObservationRace)), true},
		"route race":      {fmt.Errorf("installed routing evidence: %w", errors.Join(openwrt.ErrChanged, linuxroute.ErrDrift)), true},
		"route notice":    {errors.Join(openwrt.ErrChanged, inventory.ErrLocalRoutingChanged), true},
		"route conflict":  {errors.Join(openwrt.ErrChanged, linuxroute.ErrDrift, openwrt.ErrFW4BindingConflict), false},
		"drift":           {openwrt.ErrChanged, false},
		"wrapped drift":   {fmt.Errorf("installed fw4 hooks: %w", openwrt.ErrChanged), false},
		"drift with race": {errors.Join(openwrt.ErrRoutedLease, openwrt.ErrObservationRace), false},
		"joined drift":    {errors.Join(openwrt.ErrChanged, openwrt.ErrFW4Lease), false},
		"command failure": {openwrt.ErrObservation, false},
		"failed reread":   {errors.Join(openwrt.ErrChanged, openwrt.ErrObservation), false},
	} {
		t.Run(name, func(t *testing.T) {
			var failure error
			v := &dnsGateVerifier{parentCtx: t.Context(),
				observe: func(context.Context, openwrt.PolicyPreparation) (openwrt.FW4RoutedInstallationObservation, error) {
					return openwrt.FW4RoutedInstallationObservation{}, failure
				}}
			if err := v.refresh(t.Context(), record, true); err != nil {
				t.Fatal(err)
			}
			failure = test.err
			if err := v.refresh(t.Context(), record, true); !errors.Is(err, test.err) {
				t.Fatalf("got %v", err)
			}
			if v.isValid() != test.grace {
				t.Fatalf("valid = %t, want %t", v.isValid(), test.grace)
			}
			// Grace never outlives the last successful verification.
			v.mu.Lock()
			v.verifiedAt = time.Now().Add(-dnsGateVerifyTTL)
			v.mu.Unlock()
			_ = v.refresh(t.Context(), record, true)
			if v.isValid() {
				t.Fatal("expired verification stayed valid")
			}
		})
	}
}

func TestDNSGateVerifierGraceCoversUnfinishedObservation(t *testing.T) {
	record := openWrtPolicyRecord{Phase: "verified", BootID: "boot", Result: &OpenWrtRoutedResult{}}
	parent, stop := context.WithCancel(t.Context())
	defer stop()
	started := make(chan struct{})
	block := false
	v := &dnsGateVerifier{parentCtx: parent,
		observe: func(ctx context.Context, _ openwrt.PolicyPreparation) (openwrt.FW4RoutedInstallationObservation, error) {
			if block {
				close(started)
				<-ctx.Done()
				return openwrt.FW4RoutedInstallationObservation{}, errors.Join(openwrt.ErrChanged, openwrt.ErrObservation)
			}
			return openwrt.FW4RoutedInstallationObservation{}, nil
		}}
	if err := v.refresh(t.Context(), record, true); err != nil {
		t.Fatal(err)
	}
	block = true
	go func() { <-started; stop() }()
	if err := v.refresh(t.Context(), record, true); !errors.Is(err, openwrt.ErrObservation) {
		t.Fatalf("got %v", err)
	}
	if !v.isValid() {
		t.Fatal("an unfinished observation discarded a fresh verification")
	}
	v.mu.Lock()
	v.verifiedAt = time.Now().Add(-dnsGateVerifyTTL)
	v.mu.Unlock()
	if v.isValid() {
		t.Fatal("expired verification stayed valid")
	}
}

// gateJournalFixture writes a record file and primes the verifier with its
// decoded form, so the tests need not build a complete installation.
func gateJournalFixture(t *testing.T, v *dnsGateVerifier, dir string, record openWrtPolicyRecord) {
	t.Helper()
	raw := []byte(record.Phase + record.Permit.OperationID)
	next := filepath.Join(dir, "next")
	if err := os.WriteFile(next, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, filepath.Join(dir, openWrtPolicyRecordName)); err != nil {
		t.Fatal(err)
	}
	v.recordValid, v.recordSHA256, v.record = true, sha256.Sum256(raw), record
}

func gatePolicyRecord(phase, group string, listen netip.AddrPort) openWrtPolicyRecord {
	r := openWrtPolicyRecord{Phase: phase, Permit: domain.InitialBlockPermit{OperationID: group}}
	r.Plan.Preparation.Candidate.Program.DNS = &domain.OpenWrtDNSPolicy{
		Gate:  &domain.OpenWrtDNSGate{Listen: listen, Forwarders: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		Group: domain.DNSDomainGroup{Version: domain.DNSGroupVersion{GroupID: group}},
	}
	if phase == "verified" {
		r.Result = &OpenWrtRoutedResult{}
	}
	return r
}

func TestDNSGateClassificationCoversBothSidesOfAChange(t *testing.T) {
	listen := netip.MustParseAddrPort("127.0.0.1:5335")
	groups := func(r openWrtPolicyRecord) string {
		policy, found := dnsGateClassification(r, listen)
		if !found {
			return "none"
		}
		var ids []string
		for _, group := range policy.DomainGroups() {
			ids = append(ids, group.Version.GroupID)
		}
		return strings.Join(ids, ",")
	}
	previous := gatePolicyRecord("verified", "old", listen)
	for _, phase := range []string{"activating", "restoring", "conflict"} {
		r := gatePolicyRecord(phase, "new", listen)
		r.Previous = &previous
		if got := groups(r); got != "new,old" {
			t.Errorf("%s: %s", phase, got)
		}
		if len(r.Plan.Preparation.Candidate.Program.DNS.AdditionalGroups) != 0 {
			t.Error("classification changed the record")
		}
	}
	narrowed := gatePolicyRecord("activating", "new", listen)
	narrowed.Plan.Preparation.Candidate.Program.DNS.Gate.Forwarders = nil
	narrowed.Previous = &previous
	if policy, _ := dnsGateClassification(narrowed, listen); len(policy.Gate.Forwarders) != 1 || narrowed.Plan.Preparation.Candidate.Program.DNS.Gate.Forwarders != nil {
		t.Error("clients of the previous side are refused, or the record changed")
	}
	removal := openWrtPolicyRecord{Phase: "activating", Previous: &previous}
	if got := groups(removal); got != "old" {
		t.Errorf("removal: %s", got)
	}
	if got := groups(previous); got != "old" {
		t.Errorf("verified: %s", got)
	}
	if got := groups(openWrtPolicyRecord{}); got != "none" {
		t.Errorf("empty: %s", got)
	}
	if got := groups(gatePolicyRecord("verified", "x", netip.MustParseAddrPort("127.0.0.1:1"))); got != "none" {
		t.Errorf("other listener: %s", got)
	}
}

func TestDNSGateBeginNeedsNoProofButVerifyDoes(t *testing.T) {
	listen := netip.MustParseAddrPort("127.0.0.1:5335")
	loopback := netip.MustParseAddr("127.0.0.1")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var failure error
	v := &dnsGateVerifier{parentCtx: t.Context(),
		observe: func(context.Context, openwrt.PolicyPreparation) (openwrt.FW4RoutedInstallationObservation, error) {
			return openwrt.FW4RoutedInstallationObservation{}, failure
		}}
	gate := openWrtDNSGate{journal: dir, listen: listen, verifier: v}
	reasonOf := func(err error) dnsgate.Reason {
		var rejection *dnsgate.Rejection
		if errors.As(err, &rejection) {
			return rejection.Reason
		}
		return ""
	}
	if _, err := gate.begin(t.Context(), loopback); reasonOf(err) != dnsgate.ReasonBeginPolicy {
		t.Fatalf("no installation: %v", err)
	}
	record := gatePolicyRecord("verified", "one", listen)
	gateJournalFixture(t, v, dir, record)
	if _, err := gate.begin(t.Context(), netip.MustParseAddr("192.0.2.9")); reasonOf(err) != dnsgate.ReasonBeginSource {
		t.Fatalf("unregistered source: %v", err)
	}
	session, err := gate.begin(t.Context(), loopback)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Verify(t.Context()); err != nil {
		t.Fatal(err)
	}

	// Drift stops protected names only.
	failure = openwrt.ErrChanged
	_ = v.refresh(t.Context(), record, true)
	if session, err = gate.begin(t.Context(), loopback); err != nil {
		t.Fatalf("drift stopped classification: %v", err)
	}
	if err := session.Verify(t.Context()); !errors.Is(err, openwrt.ErrChanged) {
		t.Fatalf("drift verified: %v", err)
	}
	if _, err := session.Admit(t.Context(), nil, nil); !errors.Is(err, openwrt.ErrChanged) {
		t.Fatalf("drift admitted: %v", err)
	}
	session.Close()

	// A replaced record refuses the session that classified against the old one.
	failure = nil
	stale, err := gate.begin(t.Context(), loopback)
	if err != nil {
		t.Fatal(err)
	}
	gateJournalFixture(t, v, dir, gatePolicyRecord("verified", "two", listen))
	if err := stale.Verify(t.Context()); reasonOf(err) != dnsgate.ReasonVerifyPhase {
		t.Fatalf("stale classification verified: %v", err)
	}

	// An installation in progress holds the lock: names are still classified
	// at once and protected ones are refused without waiting for it.
	gateJournalFixture(t, v, dir, gatePolicyRecord("activating", "three", listen))
	held, err := openNodeJournalRaw(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if session, err = gate.begin(ctx, loopback); err != nil {
		t.Fatalf("installation stopped classification: %v", err)
	}
	if err := session.Verify(ctx); reasonOf(err) != dnsgate.ReasonVerifyPhase || ctx.Err() != nil {
		t.Fatalf("unfinished installation: %v", err)
	}

	// An unreadable record keeps the last classification.
	if err := os.WriteFile(filepath.Join(dir, openWrtPolicyRecordName), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if session, err = gate.begin(ctx, loopback); err != nil {
		t.Fatalf("unreadable record stopped classification: %v", err)
	}
	if err := session.Verify(ctx); err == nil {
		t.Fatal("unreadable record verified")
	}

	// A record of another version is no proof, but its names are protected.
	newer, err := json.Marshal(gatePolicyRecord("verified", "four", listen))
	if err != nil {
		t.Fatal(err)
	}
	newer = append(newer[:len(newer)-1], []byte(`,"addedLater":true}`)...)
	if err := os.WriteFile(filepath.Join(dir, openWrtPolicyRecordName), newer, 0600); err != nil {
		t.Fatal(err)
	}
	for _, verifier := range []*dnsGateVerifier{v, {parentCtx: t.Context()}} {
		session, err := openWrtDNSGate{journal: dir, listen: listen, verifier: verifier}.begin(ctx, loopback)
		if err != nil {
			t.Fatal(err)
		}
		policy := session.Policy()
		if !slices.ContainsFunc(policy.DomainGroups(), func(g domain.DNSDomainGroup) bool { return g.Version.GroupID == "four" }) {
			t.Fatal("names of a newer record are not protected")
		}
		if err := session.Verify(ctx); reasonOf(err) != dnsgate.ReasonVerifyPhase {
			t.Fatalf("newer record verified: %v", err)
		}
	}
}

func TestDNSClassSinkRebuildRetriesUntilSettled(t *testing.T) {
	listen := netip.MustParseAddrPort("127.0.0.1:5335")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := rebuildDNSClassSink(t.Context(), dir, listen); err != nil {
		t.Fatalf("nothing installed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, openWrtPolicyRecordName), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := rebuildDNSClassSink(t.Context(), dir, listen); !errors.Is(err, errDNSClassSinkPending) {
		t.Fatalf("unreadable record: %v", err)
	}
	if err := rebuildDNSClassSink(t.Context(), filepath.Join(dir, "absent"), listen); !errors.Is(err, errDNSClassSinkPending) {
		t.Fatalf("unavailable journal: %v", err)
	}
}
