//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestOpenWrtReadinessSampleRequiresTheSameAssignmentAndFreshTime(t *testing.T) {
	capture := time.Now().UTC()
	assignment := domain.RouteStageAssignment{
		Scope: domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "wrt", NamespaceID: "root"}, Fence: 1,
		ProjectedArtifactDigest: "projection",
	}
	sample := OpenWrtReadinessSample{assignment: assignment, digest: "native-evidence", at: capture}
	replaced := assignment
	replaced.Fence++
	changed := assignment
	changed.ProjectedArtifactDigest = "different-projection"
	if !sample.reusable(assignment, capture.Add(5*time.Second)) || sample.reusable(replaced, capture) ||
		sample.reusable(changed, capture) || sample.reusable(assignment, capture.Add(8*time.Second)) ||
		sample.reusable(assignment, capture.Add(-time.Second)) {
		t.Fatal("shared native readiness escaped its original assignment or sample time")
	}
}

func burstHexDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func burstRepeatedDigest(seed byte) string { return strings.Repeat(string([]byte{seed}), 64) }

func burstStageID(platform, nodeID, namespaceID string, stage domain.NativeStage) string {
	return burstHexDigest([]byte(strings.Join([]string{compiler.MixedRoutePlanSchemaV2, platform, nodeID, namespaceID, string(stage)}, "\x00")))
}

// burstOpenWrtCapabilities builds the smallest signed OpenWrt policy
// capabilities the artifact verifier accepts: a removal program, so the
// verifier needs no route leases.
func burstOpenWrtCapabilities(t *testing.T) compiler.OpenWrtPolicyCapabilities {
	t.Helper()
	lease := domain.OpenWrtForwardLease{LeaseID: "terminal", NetworkInterface: "eth0"}
	program := domain.OpenWrtPolicyProgram{
		SchemaVersion: domain.OpenWrtPolicyProgramVersion, Lease: lease,
		Routing: domain.LinuxRoutedProgram{
			NodeID: "terminal", NamespaceID: "root", NFTVersion: "1", GuardNextHop: true,
			Prerouting: domain.LinuxRouteChain{Table: "fw4", Chain: "swy_terminal_cls", LeaseID: "terminal_cls", BaseDigest: burstRepeatedDigest('b')},
			Forwarding: domain.LinuxRouteChain{Table: "fw4", Chain: "swy_terminal", LeaseID: "terminal", BaseDigest: burstRepeatedDigest('c')},
		},
		Scope: &domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion,
			InternetDestinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}},
		RemovalOf: burstRepeatedDigest('d'),
	}
	fragment, err := compiler.RenderOpenWrtPolicy(program)
	if err != nil {
		t.Fatalf("the removal program must render: %v", err)
	}
	original := []byte("chain swy_terminal {}\n")
	preparation := domain.OpenWrtPolicyPreparation{
		SchemaVersion:         "switchyard.openwrt-policy-preparation.v2",
		OriginalDefinitions:   original,
		PriorForwardDigest:    burstRepeatedDigest('2'),
		PriorClassifierDigest: burstRepeatedDigest('3'),
		Expected: domain.OpenWrtForwardBlockPrior{L3Device: "eth0",
			NetworkDigest: burstRepeatedDigest('e'), FirewallDigest: burstRepeatedDigest('f'),
			DefinitionsDigest: burstHexDigest(original), JumpDigest: burstRepeatedDigest('1'),
			ActiveChainDigest: burstRepeatedDigest('c')},
		ClassifierJumpDigest:       burstRepeatedDigest('4'),
		ClassifierDigest:           burstRepeatedDigest('b'),
		RoutingDigest:              burstRepeatedDigest('5'),
		CandidateDefinitionsDigest: burstHexDigest(fragment),
		CandidateFW4Digest:         burstRepeatedDigest('6'),
		Candidate:                  domain.OpenWrtPolicyCandidate{NamespaceDevice: 7, NamespaceInode: 8, Program: program},
	}
	return compiler.OpenWrtPolicyCapabilities{
		SchemaVersion: compiler.OpenWrtPolicyCapabilitiesSchema,
		Model: compiler.OpenWrtPolicyModel{NodeID: "terminal", NamespaceID: "root", OwnerTenant: "tenant",
			Lease: lease, ForwardingBaseDigest: burstRepeatedDigest('c'), ClassifierBaseDigest: burstRepeatedDigest('b'),
			RemovalOf: burstRepeatedDigest('d')},
		Preparation: preparation,
	}
}

// burstArtifact builds a two-scope V3 projection whose OpenWrt scope carries
// the removal capabilities, plus the plan hash bound to those exact steps.
func burstArtifact(t *testing.T) (raw []byte, planHash, localDigest string) {
	t.Helper()
	capabilities := burstOpenWrtCapabilities(t)
	programRaw, err := json.Marshal(capabilities)
	if err != nil {
		t.Fatal(err)
	}
	localDigest = burstHexDigest(programRaw)
	manifest := domain.SnapshotManifest{CompilerVersion: compiler.MixedRouteReleaseCompilerV3,
		Snapshots: []domain.SnapshotRef{
			{Kind: domain.SnapshotIntent, Version: "burst-v1", Digest: burstRepeatedDigest('7')},
			{Kind: domain.SnapshotInventory, Version: "burst-v1", Digest: burstRepeatedDigest('8')},
			{Kind: domain.SnapshotCapabilities, Version: "burst-v1", Digest: burstRepeatedDigest('9')},
			{Kind: domain.SnapshotSources, Version: "burst-v1", Digest: burstRepeatedDigest('a')},
		}}
	ir := []byte("burst-test normalized intermediate representation")
	scopes := []compiler.StagedRouteScope{
		{RouteScope: compiler.RouteScope{NodeID: "linux0", NamespaceID: "root"}, Platform: compiler.RoutePlatformLinux},
		{RouteScope: compiler.RouteScope{NodeID: "terminal", NamespaceID: "root"}, Platform: compiler.RoutePlatformOpenWrt},
	}
	steps := []domain.NativePlanStep{}
	for _, scope := range scopes {
		digest := burstRepeatedDigest('b')
		if scope.Platform == compiler.RoutePlatformOpenWrt {
			digest = localDigest
		}
		ids := make(map[domain.NativeStage]string, 4)
		for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress, domain.ActivateIngress} {
			ids[stage] = burstStageID(string(scope.Platform), scope.NodeID, scope.NamespaceID, stage)
			steps = append(steps, domain.NativePlanStep{ID: ids[stage], NodeID: scope.NodeID, Stage: stage, ArtifactDigest: digest})
		}
		steps[len(steps)-1].Prerequisites = []string{ids[domain.PrepareEgress], ids[domain.PrepareReturn], ids[domain.ProtectIngress]}
	}
	identity, err := compiler.BindNativePlan("tenant", manifest, ir, steps)
	if err != nil {
		t.Fatal(err)
	}
	artifact := compiler.StagedRouteNodeArtifact{SchemaVersion: compiler.StagedRouteNodeArtifactSchema,
		Inputs: manifest, IRDigest: burstHexDigest(ir), Scopes: scopes, Steps: identity.Steps, OpenWrt: &capabilities}
	raw, err = json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	return raw, identity.Hash, localDigest
}

func burstAssignment(raw []byte, planHash string) domain.RouteStageAssignment {
	return domain.RouteStageAssignment{
		Scope:    domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "terminal", NamespaceID: "root"},
		Platform: "openwrt", AuthorityID: "burst-authority", Epoch: "burst-epoch", AuthorityGeneration: 1,
		Fence: 1, ExpectedRevision: 1, ProjectedArtifactDigest: burstHexDigest(raw),
		Release: domain.RouteStageRelease{ResourceID: "policy-package", WorkID: "work-" + strings.Repeat("a", 64),
			Revision: 1, InputGeneration: 1, PlanHash: planHash, ArtifactDigest: strings.Repeat("b", 64)},
	}
}

// burstPermits writes one journal checkpoint per readiness stage and returns
// the matching permits and proofs in prepare-egress, prepare-return,
// protect-ingress order.
func burstPermits(t *testing.T, key ed25519.PrivateKey, dir string, assignment domain.RouteStageAssignment,
	localDigest string, receiptAt time.Time,
) ([]domain.RouteStagePermit, []domain.SignedRouteStageReceipt) {
	t.Helper()
	var permits []domain.RouteStagePermit
	var proofs []domain.SignedRouteStageReceipt
	issued := receiptAt.Add(-time.Minute)
	for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress} {
		target := domain.RouteStageIdentity{
			Scope:    domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "terminal", NamespaceID: "root"},
			Platform: "openwrt", StepID: burstStageID("openwrt", "terminal", "root", stage),
			Stage: stage, ProgramDigest: localDigest,
		}
		permit := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment,
			Target: target, AttemptFence: 1, OperationID: "burst-" + string(stage),
			IssuedAt: issued.Format(time.RFC3339Nano), ExpiresAt: issued.Add(2 * time.Minute).Format(time.RFC3339Nano)}
		journal, err := openRouteNodeJournal(dir, permit.Assignment, key)
		if err != nil {
			t.Fatal(err)
		}
		format, supported := readOnlyStageFormat(stage)
		if !supported {
			journal.close()
			t.Fatalf("stage %s lost its journal format", stage)
		}
		measurement := routeStageMeasurement{SchemaVersion: format.version, Permit: permit,
			ObservedAt: receiptAt.Format(time.RFC3339Nano), ObservationDigest: burstRepeatedDigest('5')}
		journalDigest, err := routeStageMeasurementDigest(measurement)
		if err != nil {
			journal.close()
			t.Fatal(err)
		}
		proof, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
			Permit: permit, ObservedAt: measurement.ObservedAt, ObservationDigest: measurement.ObservationDigest,
			JournalDigest: journalDigest}, key)
		if err != nil {
			journal.close()
			t.Fatal(err)
		}
		err = journal.writeRecord(routeStageJournalFile(format.filePrefix, permit.Target.StepID, permit.Assignment.Fence),
			routeStageJournalLimit, readOnlyRouteStageJournal{Measurement: measurement, Proof: proof})
		journal.close()
		if err != nil {
			t.Fatal(err)
		}
		permits = append(permits, permit)
		proofs = append(proofs, proof)
	}
	return permits, proofs
}

func burstAuthorize(artifact []byte, failed map[domain.NativeStage]bool) func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error) {
	return func(_ context.Context, proof domain.SignedRouteStageReceipt) ([]byte, error) {
		if failed[proof.Receipt.Permit.Target.Stage] {
			return nil, domain.ErrRouteStagePermit
		}
		return artifact, nil
	}
}

func TestOpenWrtReadinessBurstSignsOneSharedMeasurementTime(t *testing.T) {
	ctx := context.Background()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	dir := t.TempDir()
	raw, planHash, localDigest := burstArtifact(t)
	assignment := burstAssignment(raw, planHash)
	receiptAt := time.Now().UTC().Add(-3 * time.Second)
	permits, proofs := burstPermits(t, key, dir, assignment, localDigest, receiptAt)
	// The measurement completed one second ago; signing happens later, so
	// every observation must carry the original time, never the signing time.
	sample := OpenWrtReadinessSample{assignment: assignment, digest: burstRepeatedDigest('5'), at: time.Now().UTC().Add(-time.Second)}
	observations, errs := refreshOpenWrtReadinessBurst(ctx, dir, permits, sample, key, burstAuthorize(raw, nil))
	if len(observations) != len(permits) {
		t.Fatalf("burst returned %d observations for %d permits", len(observations), len(permits))
	}
	for i, observation := range observations {
		if errs[i] != nil {
			t.Fatalf("stage %s failed: %v", permits[i].Target.Stage, errs[i])
		}
		if observation.Observation.ObservedAt != sample.at.Format(time.RFC3339Nano) {
			t.Fatalf("stage %s signed %q instead of the shared measurement time %q", permits[i].Target.Stage,
				observation.Observation.ObservedAt, sample.at.Format(time.RFC3339Nano))
		}
		if observation.Observation.Target != permits[i].Target || observation.Observation.OperationID != permits[i].OperationID {
			t.Fatalf("stage %s observation escaped its own permit", permits[i].Target.Stage)
		}
		digest, err := proofs[i].Digest()
		if err != nil || observation.Observation.ReceiptDigest != digest {
			t.Fatalf("stage %s signed the wrong receipt digest: %v", permits[i].Target.Stage, err)
		}
	}
}

func TestOpenWrtReadinessBurstIsolatesOneFailedStage(t *testing.T) {
	ctx := context.Background()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	dir := t.TempDir()
	raw, planHash, localDigest := burstArtifact(t)
	assignment := burstAssignment(raw, planHash)
	receiptAt := time.Now().UTC().Add(-3 * time.Second)
	permits, _ := burstPermits(t, key, dir, assignment, localDigest, receiptAt)
	sample := OpenWrtReadinessSample{assignment: assignment, digest: burstRepeatedDigest('5'), at: receiptAt.Add(time.Second)}
	// The protect-ingress claim fails; the other two stages must still sign.
	failed := map[domain.NativeStage]bool{domain.ProtectIngress: true}
	observations, errs := refreshOpenWrtReadinessBurst(ctx, dir, permits, sample, key, burstAuthorize(raw, failed))
	if errs[2] == nil {
		t.Fatal("the failing stage claim must be reported")
	}
	for i := range 2 {
		if errs[i] != nil {
			t.Fatalf("a sibling claim failure leaked into stage %s: %v", permits[i].Target.Stage, errs[i])
		}
		if observations[i].Observation.ObservedAt != sample.at.Format(time.RFC3339Nano) {
			t.Fatalf("stage %s signed %q instead of the shared measurement time", permits[i].Target.Stage, observations[i].Observation.ObservedAt)
		}
	}
}

func TestOpenWrtReadinessBurstRefusesAnExpiredSample(t *testing.T) {
	ctx := context.Background()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	dir := t.TempDir()
	raw, planHash, localDigest := burstArtifact(t)
	assignment := burstAssignment(raw, planHash)
	receiptAt := time.Now().UTC().Add(-12 * time.Second)
	permits, _ := burstPermits(t, key, dir, assignment, localDigest, receiptAt)
	// Nine seconds old: beyond the eight-second reuse window, so no stage may
	// sign with the stale digest.
	sample := OpenWrtReadinessSample{assignment: assignment, digest: burstRepeatedDigest('5'), at: time.Now().UTC().Add(-9 * time.Second)}
	observations, errs := refreshOpenWrtReadinessBurst(ctx, dir, permits, sample, key, burstAuthorize(raw, nil))
	for i := range permits {
		if errs[i] == nil {
			t.Fatalf("stage %s signed with an expired shared sample", permits[i].Target.Stage)
		}
		if observations[i].Observation.ObservedAt != "" {
			t.Fatalf("stage %s kept a signed observation for an expired sample", permits[i].Target.Stage)
		}
	}
}

func TestOpenWrtReadinessMeasureTakesOneSharedSample(t *testing.T) {
	ctx := context.Background()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	dir := t.TempDir()
	raw, planHash, localDigest := burstArtifact(t)
	assignment := burstAssignment(raw, planHash)
	receiptAt := time.Now().UTC().Add(-3 * time.Second)
	permits, _ := burstPermits(t, key, dir, assignment, localDigest, receiptAt)
	calls := 0
	observe := func(context.Context, compiler.StagedRouteNodeArtifact) (string, error) {
		calls++
		return burstRepeatedDigest('6'), nil
	}
	var sample OpenWrtReadinessSample
	got, err := sample.measure(ctx, dir, permits[0], key, burstAuthorize(raw, nil), observe)
	if err != nil || calls != 1 || got.digest != burstRepeatedDigest('6') || got.assignment != assignment || got.at.IsZero() {
		t.Fatalf("first measure = %+v, %v (native reads %d)", got, err, calls)
	}
	if sample.digest != got.digest || !sample.at.Equal(got.at) {
		t.Fatal("the receiver did not retain the measured sample")
	}
	// A fresh sample is reused without another native read.
	again, err := sample.measure(ctx, dir, permits[0], key, burstAuthorize(raw, nil), observe)
	if err != nil || calls != 1 || again != got {
		t.Fatalf("reuse measure = %+v, %v (native reads %d)", again, err, calls)
	}
}
