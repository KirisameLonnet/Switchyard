package etcd

import (
	"errors"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func TestIsolatedOpenWrtActivationFailureDoesNotPublishReadiness(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	digest := strings.Repeat("a", 64)
	projection := []byte("test projection")
	assignment := domain.RouteStageAssignment{
		Scope: f.scope.NodeRecoveryScope, Platform: "openwrt", AuthorityID: f.head.AuthorityID, Epoch: f.head.Epoch,
		AuthorityGeneration: f.head.Generation, Fence: 1, ProjectedArtifactDigest: digestBytes(projection),
		Release: domain.RouteStageRelease{ResourceID: "test-policy", WorkID: "work-" + digest, Revision: 1,
			InputGeneration: 1, PlanHash: digest, ArtifactDigest: digest},
	}
	now := time.Now().UTC()
	permit := domain.RouteStagePermit{
		SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment,
		Target: domain.RouteStageIdentity{Scope: f.scope.NodeRecoveryScope, Platform: "openwrt", Stage: domain.ActivateIngress,
			StepID: digest, ProgramDigest: digest},
		AttemptFence: 1, OperationID: "test-openwrt-activation",
		IssuedAt: now.Add(-2 * time.Second).Format(time.RFC3339Nano), ExpiresAt: now.Add(-time.Second).Format(time.RFC3339Nano),
	}
	assignmentJSON := string(reverseDevicePolicyJSON(t, stagedRouteAssignment{Assignment: assignment, Projection: projection}))
	permitJSON := string(reverseDevicePolicyJSON(t, routeStageRecord{Permit: permit, ReleaseRevision: 1, InputFence: digest, RequestedTTL: time.Second}))
	if _, err := f.primary.Txn(f.ctx).Then(
		clientv3.OpPut(routeStageAssignmentKey(f.root, f.scope.NodeRecoveryScope), assignmentJSON),
		clientv3.OpPut(routeStageAssignmentHistory(f.root, assignment), assignmentJSON),
		clientv3.OpPut(routeStagePermitKey(f.root, permit.Target), permitJSON),
		clientv3.OpPut(routeStageOperationKey(f.root, f.scope.NodeRecoveryScope, permit.OperationID), permitJSON),
	).Commit(); err != nil {
		t.Fatal(err)
	}
	code := domain.OpenWrtActivationReauthorization
	signed, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{
		SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit, ObservedAt: now.Format(time.RFC3339Nano),
		FailureCode: code, FailureSummary: domain.OpenWrtActivationFailureSummary(code),
	}, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	tampered := signed
	tampered.Receipt.FailureCode = domain.OpenWrtActivationNative
	tampered.Receipt.FailureSummary = domain.OpenWrtActivationFailureSummary(tampered.Receipt.FailureCode)
	if err := f.store.RecordRouteStageReceipt(f.ctx, tampered); !errors.Is(err, domain.ErrRouteStageReceipt) {
		t.Fatalf("tampered reason accepted: %v", err)
	}
	for range 2 {
		if err := f.store.RecordRouteStageReceipt(f.ctx, signed); err != nil {
			t.Fatal(err)
		}
	}
	result, err := f.primary.Txn(f.ctx).Then(
		clientv3.OpGet(routeStageFailureKey(f.root, permit.Target, assignment.Fence)),
		clientv3.OpGet(routeStageReadyKey(f.root, permit.Target, assignment.Fence)),
		clientv3.OpGet(routeStageReceiptKey(f.root, f.scope.NodeRecoveryScope, permit.OperationID)),
		clientv3.OpGet(routeStageConfirmedKey(f.root, f.scope.NodeRecoveryScope)),
	).Commit()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := transactionReads(result.Responses, 4)
	if err != nil || rows[0] == nil || rows[1] != nil || rows[2] != nil || rows[3] != nil {
		t.Fatalf("wanted only a durable failure record: %v", err)
	}
	if stored, valid := readRouteStageFailure(rows[0], f.head); !valid || stored.Receipt.FailureCode != code || rows[0].Version != 1 {
		t.Fatal("failure record did not survive an identical retry")
	}
	if _, valid := readSignedRouteStage(rows[0], f.head); valid {
		t.Fatal("a failure was accepted as a successful stage receipt")
	}
}
