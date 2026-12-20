//go:build linux

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

func openWrtBlockHandoverFixture(t *testing.T) (openWrtBlockRecord, domain.SignedOpenWrtBlockInstallation, domain.InitialBlockPermit, domain.OpenWrtForwardBlockPlan) {
	t.Helper()
	digest := strings.Repeat("a", 64)
	expiry := time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
	p1 := domain.InitialBlockPermit{
		TenantID: "tenant", NodeID: "router", NamespaceID: "root", LeaseID: "roles",
		OperationID: "op-a1", Epoch: "a-e1", PlanHash: digest, ArtifactDigest: digest,
		ExpiresAt: expiry, ReleaseResourceID: "policy", ReleaseWorkID: "work-1",
		TargetRevision: 1, InputGeneration: 1, Platform: domain.InitialBlockOpenWrtFW4,
	}
	plan1 := domain.OpenWrtForwardBlockPlan{
		Lease:    domain.OpenWrtForwardLease{LeaseID: "roles", NetworkInterface: "lan"},
		Expected: domain.OpenWrtForwardBlockPrior{L3Device: "eth0", JumpDigest: digest, DefinitionsDigest: digest, ActiveChainDigest: digest},
	}
	result := &OpenWrtBlockResult{
		OperationID: p1.OperationID, PlanHash: p1.PlanHash, WorkID: p1.ReleaseWorkID,
		TargetRevision: p1.TargetRevision, ActiveChainDigest: digest, DefinitionsDigest: digest, ManagementDigest: digest,
	}
	signed := domain.SignedOpenWrtBlockInstallation{
		Installation: domain.OpenWrtBlockInstallation{
			SchemaVersion: domain.OpenWrtBlockReceiptVersion, AuthorityID: "auth-a", AuthorityGeneration: 1,
			Permit: p1, ActiveChainDigest: digest, DefinitionsDigest: digest, ManagementDigest: digest,
		},
	}
	raw, err := json.Marshal(&signed)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	rec := openWrtBlockRecord{
		Version: "switchyard.openwrt-fw4-journal.v1", AuthorityID: "auth-a", AuthorityGeneration: 1,
		Phase: "verified", Permit: p1, Change: openwrt.FW4BlockChange{Plan: plan1},
		Management: digest, PreparedAt: time.Now().UTC(), Deadline: time.Now().Add(10 * time.Second).UTC(),
		BootID: "11111111-1111-1111-1111-111111111111", Result: result,
	}
	p2 := p1
	p2.OperationID, p2.Epoch, p2.ReleaseWorkID = "op-b2", "b-e1", "work-2"
	p2.PreviousRevision, p2.TargetRevision, p2.InputGeneration = 1, 2, 2
	p2.PlanHash = strings.Repeat("b", 64)
	plan2 := plan1
	plan2.PreviousReceiptDigest = hex.EncodeToString(sum[:])
	return rec, signed, p2, plan2
}

func TestOpenWrtBlockPredecessorHandoverBetweenAuthorities(t *testing.T) {
	registry, err := OpenAuthorityRegistry(filepath.Join(t.TempDir(), "registry.json"), []string{"auth-a", "auth-b"}, "auth-a")
	if err != nil {
		t.Fatal(err)
	}
	SetRouteAuthorityRegistry(registry)
	t.Cleanup(func() { SetRouteAuthorityRegistry(nil) })
	if err := registry.Record("auth-a", "a-e1", 1); err != nil {
		t.Fatal(err)
	}

	rec, signed, p2, plan2 := openWrtBlockHandoverFixture(t)
	assignB := OpenWrtBlockAssignment{AuthorityID: "auth-b", AuthorityGeneration: 1, Permit: p2, Plan: plan2, Predecessor: &signed}
	if rec.matchesOpenWrtPredecessor(assignB) {
		t.Fatal("inactive peer matched OpenWrt block predecessor")
	}
	if err := registry.SetActive("auth-b"); err != nil {
		t.Fatal(err)
	}
	if !rec.matchesOpenWrtPredecessor(assignB) {
		t.Fatal("active trusted peer failed OpenWrt block handover")
	}
	// Same epoch under a different inactive authority must never bypass handover.
	sameEpoch := assignB
	sameEpoch.Permit.Epoch = rec.Permit.Epoch
	sameEpoch.AuthorityID = "stranger"
	if rec.matchesOpenWrtPredecessor(sameEpoch) {
		t.Fatal("unknown authority matched OpenWrt block predecessor")
	}
	// Broken input generation / predecessor digest remain rejected.
	stale := assignB
	stale.Permit.InputGeneration = rec.Permit.InputGeneration
	if rec.matchesOpenWrtPredecessor(stale) {
		t.Fatal("handover accepted stale input generation")
	}
	tampered := assignB
	tampered.Plan.PreviousReceiptDigest = strings.Repeat("0", 64)
	if rec.matchesOpenWrtPredecessor(tampered) {
		t.Fatal("handover accepted mismatched predecessor receipt digest")
	}
	// Same-authority epoch jump without a handover is still refused.
	if err := registry.Record("auth-b", "b-e1", 1); err != nil {
		t.Fatal(err)
	}
	if err := registry.Record("auth-a", "a-e2", 2); err != nil {
		t.Fatal(err)
	}
	if err := registry.SetActive("auth-a"); err != nil {
		t.Fatal(err)
	}
	selfJump := assignB
	selfJump.AuthorityID, selfJump.AuthorityGeneration, selfJump.Permit.Epoch = "auth-a", 3, "a-e3"
	if rec.matchesOpenWrtPredecessor(selfJump) {
		t.Fatal("same-authority epoch jump bypassed strict continuation")
	}
	// Failback from B's verified record: rolled-back A gen 1 is refused, fresh A gen 3 succeeds.
	digest := strings.Repeat("a", 64)
	signedB := domain.SignedOpenWrtBlockInstallation{
		Installation: domain.OpenWrtBlockInstallation{
			SchemaVersion: domain.OpenWrtBlockReceiptVersion, AuthorityID: "auth-b", AuthorityGeneration: 1,
			Permit: p2, ActiveChainDigest: digest, DefinitionsDigest: digest, ManagementDigest: digest,
		},
	}
	rawB, err := json.Marshal(&signedB)
	if err != nil {
		t.Fatal(err)
	}
	sumB := sha256.Sum256(rawB)
	recB := rec
	recB.AuthorityID, recB.AuthorityGeneration, recB.Permit = "auth-b", 1, p2
	recB.Change.Plan = plan2
	recB.Result = &OpenWrtBlockResult{
		OperationID: p2.OperationID, PlanHash: p2.PlanHash, WorkID: p2.ReleaseWorkID,
		TargetRevision: p2.TargetRevision, ActiveChainDigest: digest, DefinitionsDigest: digest, ManagementDigest: digest,
	}
	p3 := p2
	p3.OperationID, p3.Epoch, p3.ReleaseWorkID = "op-a3", "a-e1", "work-3"
	p3.PreviousRevision, p3.TargetRevision, p3.InputGeneration = 2, 3, 3
	p3.PlanHash = strings.Repeat("c", 64)
	plan3 := plan2
	plan3.PreviousReceiptDigest = hex.EncodeToString(sumB[:])
	staleA := OpenWrtBlockAssignment{AuthorityID: "auth-a", AuthorityGeneration: 1, Permit: p3, Plan: plan3, Predecessor: &signedB}
	if recB.matchesOpenWrtPredecessor(staleA) {
		t.Fatal("rolled-back authority matched OpenWrt block predecessor on failback")
	}
	freshA := staleA
	freshA.AuthorityGeneration, freshA.Permit.Epoch = 3, "a-e3"
	if !recB.matchesOpenWrtPredecessor(freshA) {
		t.Fatal("fresh authority could not advance OpenWrt block chain on failback")
	}
	// Persisted cross-authority check stays valid regardless of which trusted site is active.
	if !storedAuthorityHandover("auth-b", "auth-a") {
		t.Fatal("stored cross-authority handover failed for trusted pair")
	}
	if storedAuthorityHandover("stranger", "auth-a") {
		t.Fatal("stored cross-authority handover admitted unknown authority")
	}
}

func TestOpenWrtPolicyHandoverBetweenAuthorities(t *testing.T) {
	registry, err := OpenAuthorityRegistry(filepath.Join(t.TempDir(), "registry.json"), []string{"auth-a", "auth-b"}, "auth-a")
	if err != nil {
		t.Fatal(err)
	}
	SetRouteAuthorityRegistry(registry)
	t.Cleanup(func() { SetRouteAuthorityRegistry(nil) })
	if err := registry.Record("auth-a", "a-e1", 1); err != nil {
		t.Fatal(err)
	}

	oldProgram := domain.OpenWrtPolicyProgram{Routing: domain.LinuxRoutedProgram{
		ManagedSources: []domain.LinuxForwardBlock{{SubjectID: "device", Interface: "eth2", Source: netip.MustParsePrefix("192.0.2.10/32")}},
	}}
	old := openWrtPolicyRecord{
		AuthorityID: "auth-a", AuthorityGeneration: 1, Phase: "verified",
		Permit:     domain.InitialBlockPermit{TenantID: "tenant", NodeID: "router", NamespaceID: "root", LeaseID: "roles", ReleaseResourceID: "policy", TargetRevision: 4, Epoch: "a-e1"},
		Management: strings.Repeat("d", 64),
		Plan:       compiler.OpenWrtPolicyCapabilities{Preparation: domain.OpenWrtPolicyPreparation{Candidate: domain.OpenWrtPolicyCandidate{Program: oldProgram}}},
		Result: &OpenWrtRoutedResult{Rules: openwrt.FW4RoutedInstallationObservation{
			DefinitionsDigest: strings.Repeat("a", 64), ForwardDigest: strings.Repeat("b", 64), ClassifierDigest: strings.Repeat("c", 64),
		}},
	}
	next := openWrtPolicyRecord{
		AuthorityID: "auth-b", AuthorityGeneration: 1, Phase: "activating",
		Permit: old.Permit, Management: old.Management,
	}
	next.Permit.Epoch = "b-e1"
	next.Permit.PreviousRevision = old.Permit.TargetRevision
	next.Permit.TargetRevision++
	next.Plan.Preparation = domain.OpenWrtPolicyPreparation{
		Expected:              domain.OpenWrtForwardBlockPrior{DefinitionsDigest: old.Result.Rules.DefinitionsDigest},
		PriorForwardDigest:    old.Result.Rules.ForwardDigest,
		PriorClassifierDigest: old.Result.Rules.ClassifierDigest,
		Candidate:             domain.OpenWrtPolicyCandidate{Program: domain.OpenWrtPolicyProgram{}},
	}

	if next.succeeds(old) {
		t.Fatal("inactive peer advanced OpenWrt policy across authorities")
	}
	if err := registry.SetActive("auth-b"); err != nil {
		t.Fatal(err)
	}
	if !next.succeeds(old) {
		t.Fatal("active trusted peer could not hand over OpenWrt policy")
	}
	// Unknown authority and broken management digest stay rejected.
	unknown := next
	unknown.AuthorityID = "stranger"
	if unknown.succeeds(old) {
		t.Fatal("unknown authority handed over OpenWrt policy")
	}
	drifted := next
	drifted.Management = strings.Repeat("e", 64)
	if drifted.succeeds(old) {
		t.Fatal("handover ignored management path drift")
	}
	// Persisted check still recognizes A->B after switching active back to A.
	if err := registry.SetActive("auth-a"); err != nil {
		t.Fatal(err)
	}
	if !next.succeedsPersisted(old) {
		t.Fatal("persisted OpenWrt policy handover rejected after active changed")
	}
	if next.succeeds(old) {
		t.Fatal("live admission accepted inactive peer after active returned to A")
	}
	// Failback to A with a newer generation succeeds; old gen 1 fails.
	if err := registry.Record("auth-a", "a-e1", 1); err != nil {
		t.Fatal(err)
	}
	if err := registry.Record("auth-b", "b-e1", 1); err != nil {
		t.Fatal(err)
	}
	next.Phase = "verified"
	next.Result = old.Result
	backStale := next
	backStale.AuthorityID, backStale.AuthorityGeneration, backStale.Permit.Epoch = "auth-a", 0, "a-e0"
	backStale.Permit.PreviousRevision = next.Permit.TargetRevision
	backStale.Permit.TargetRevision++
	if backStale.succeeds(next) {
		t.Fatal("rolled-back authority succeeded on OpenWrt policy failback")
	}
	backFresh := backStale
	backFresh.AuthorityGeneration, backFresh.Permit.Epoch = 2, "a-e2"
	if !backFresh.succeeds(next) {
		t.Fatal("fresh authority could not take back OpenWrt policy on failback")
	}
}
