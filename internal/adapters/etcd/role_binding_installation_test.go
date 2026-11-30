package etcd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type bindingInstallationTestState struct {
	permit  domain.RoleBindingPlanPermit
	receipt domain.SignedRoleBindingInstallation
	node    *NodeBlockAuthority
}

func bindingTestPermit(t *testing.T, f inventoryAuthorityFixture, result controller.CommitResult, preview controller.RoleBindingPreview) domain.RoleBindingPlanPermit {
	t.Helper()
	var plan compiler.RoleBindingCompilation
	if err := json.Unmarshal(preview.Compilation, &plan); err != nil {
		t.Fatal(err)
	}
	return domain.RoleBindingPlanPermit{SchemaVersion: domain.RoleBindingPermitVersion, TenantID: f.scope.TenantID, NodeID: f.scope.NodeID, NamespaceID: f.scope.NamespaceID,
		ResourceID: plan.IR.ResourceID, WorkID: result.WorkID, TargetRevision: result.Revision, InputGeneration: plan.IR.InputGeneration, PlanHash: preview.PlanHash,
		ArtifactDigest: digestBytes(preview.Compilation), AuthorityEpoch: f.head.Epoch, AuthorityGeneration: f.head.Generation, NodeFence: 1, OperationID: "binding-first-install",
		ExpiresAt: time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second).Format(time.RFC3339)}
}

func verifyBindingInstallationAssignment(t *testing.T, f inventoryAuthorityFixture, result controller.CommitResult, preview controller.RoleBindingPreview) bindingInstallationTestState {
	t.Helper()
	p := bindingTestPermit(t, f, result, preview)
	bad := p
	bad.ExpectedCurrentRevision = 1
	bad.PreviousReceiptSHA256 = p.ArtifactDigest
	bad.TargetRevision = 2
	if err := f.store.IssueRoleBindingPlan(f.ctx, bad); err == nil {
		t.Fatal("unconfirmed native predecessor was invented")
	}
	if err := f.store.IssueRoleBindingPlan(f.ctx, p); err != nil {
		t.Fatalf("issue binding plan: %v", err)
	}
	if err := f.store.IssueRoleBindingPlan(f.ctx, p); err != nil {
		t.Fatalf("exact issuance retry: %v", err)
	}
	node, err := OpenNodeBlockAuthority(f.ctx, f.authority, f.headKey, f.authorityID, f.head.AuthorityID, f.head.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	a, err := node.ReadRoleBindingPlan(f.ctx, f.primary, f.root, p)
	if err != nil || a.Permit != p || digestBytes(a.Artifact) != p.ArtifactDigest || a.Predecessor != nil {
		t.Fatalf("scoped node assignment: %+v %v", a.Permit, err)
	}
	bad = p
	bad.NodeID = "another-native-name"
	if _, err := node.ReadRoleBindingPlan(f.ctx, f.primary, f.root, bad); err == nil {
		t.Fatal("another node read the binding assignment")
	}
	var plan compiler.RoleBindingCompilation
	if err := json.Unmarshal(a.Artifact, &plan); err != nil {
		t.Fatal(err)
	}
	// This is signed adapter-contract data. Only the isolated kernel test
	// below establishes that actual native readback produced a digest.
	i := domain.RoleBindingInstallation{SchemaVersion: domain.RoleBindingInstallationVersion, AuthorityID: f.head.AuthorityID, Permit: p, ObservedDigest: plan.NativePlans[0].Program.ExpectedBaseDigest}
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	forged, _ := domain.SignRoleBindingInstallation(i, wrong)
	if err := f.store.RecordRoleBindingInstallation(f.ctx, forged); err == nil {
		t.Fatal("unpinned signer confirmed a binding")
	}
	r, err := domain.SignRoleBindingInstallation(i, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordRoleBindingInstallation(f.ctx, r); err != nil {
		t.Fatalf("record exact binding confirmation: %v", err)
	}
	if err := f.store.RecordRoleBindingInstallation(f.ctx, r); err != nil {
		t.Fatalf("receipt replay: %v", err)
	}
	changed := i
	changed.ObservedDigest = digestBytes([]byte("different-observation"))
	other, _ := domain.SignRoleBindingInstallation(changed, f.signing)
	if err := f.store.RecordRoleBindingInstallation(f.ctx, other); err == nil {
		t.Fatal("same operation changed its durable readback")
	}
	return bindingInstallationTestState{p, r, node}
}

func verifyBindingInstallationSuccessor(t *testing.T, f inventoryAuthorityFixture, old bindingInstallationTestState, result controller.CommitResult, preview controller.RoleBindingPreview) {
	t.Helper()
	p := bindingTestPermit(t, f, result, preview)
	p.ExpectedCurrentRevision = old.permit.TargetRevision
	raw, _ := json.Marshal(old.receipt)
	p.PreviousReceiptSHA256 = digestBytes(raw)
	p.NodeFence = 2
	p.OperationID = "binding-offline-unbind"
	if _, err := old.node.ReadRoleBindingPlan(f.ctx, f.primary, f.root, old.permit); err == nil {
		t.Fatal("superseded managed assignment remained executable")
	}
	if err := f.store.IssueRoleBindingPlan(f.ctx, old.permit); err != nil {
		t.Fatalf("historical issuance retry required superseded target: %v", err)
	}
	bad := p
	bad.PreviousReceiptSHA256 = digestBytes([]byte("wrong predecessor"))
	if err := f.store.IssueRoleBindingPlan(f.ctx, bad); err == nil {
		t.Fatal("wrong signed predecessor was accepted")
	}
	if err := f.store.IssueRoleBindingPlan(f.ctx, p); err != nil {
		t.Fatalf("offline owned removal permit: %v", err)
	}
	a, err := old.node.ReadRoleBindingPlan(f.ctx, f.primary, f.root, p)
	if err != nil || a.Predecessor == nil || *a.Predecessor != old.receipt {
		t.Fatalf("offline removal assignment: %v", err)
	}
	plan, err := bindingArtifact(a)
	if err != nil || plan.IR.Binding.Managed || plan.NativePlans[0].Program.Removal == nil {
		t.Fatalf("unbind lost explicit clear program: %v", err)
	}
	// An already acknowledged old operation may be replayed without moving
	// the newer current assignment or confirmed waterline backwards.
	if err := f.store.RecordRoleBindingInstallation(f.ctx, old.receipt); err != nil {
		t.Fatal(err)
	}
	r, err := domain.SignRoleBindingInstallation(domain.RoleBindingInstallation{SchemaVersion: domain.RoleBindingInstallationVersion, AuthorityID: f.head.AuthorityID, Permit: p, ObservedDigest: digestBytes([]byte("kernel-empty-chain-fixture"))}, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordRoleBindingInstallation(f.ctx, r); err != nil {
		t.Fatal(err)
	}
	current, _, _, watermark := bindingInstallationKeys(f.root, p)
	checks, err := f.primary.Txn(f.ctx).Then(clientv3.OpGet(current), clientv3.OpGet(watermark)).Commit()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := transactionReads(checks.Responses, 2)
	if err != nil {
		t.Fatal(err)
	}
	confirmed, ok := verifiedBindingReceipt(rows[1], f.head, p)
	if !ok || confirmed != r {
		t.Fatal("unbind confirmation did not advance to its exact revision")
	}
	if err := f.store.RecordRoleBindingInstallation(f.ctx, old.receipt); err != nil {
		t.Fatal(err)
	}
	final, err := f.primary.Get(f.ctx, watermark)
	if err != nil || len(final.Kvs) != 1 || final.Kvs[0].ModRevision != rows[1].ModRevision {
		t.Fatal("historical confirmation replay moved the waterline")
	}
}
