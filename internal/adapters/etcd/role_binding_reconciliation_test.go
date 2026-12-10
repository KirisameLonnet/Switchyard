package etcd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func verifyExpiredBindingReconciliation(t *testing.T, f inventoryAuthorityFixture, result controller.CommitResult, preview controller.RoleBindingPreview) {
	t.Helper()
	p := bindingTestPermit(t, f, result, preview)
	p.ExpiresAt = time.Now().UTC().Add(2 * time.Second).Truncate(time.Second).Format(time.RFC3339)
	if err := f.store.IssueRoleBindingPlan(f.ctx, p); err != nil {
		t.Fatal(err)
	}
	r, err := domain.SignRoleBindingInstallation(domain.RoleBindingInstallation{SchemaVersion: domain.RoleBindingInstallationVersion, AuthorityID: f.head.AuthorityID, Permit: p, ObservedDigest: digestBytes([]byte("signed-native-readback"))}, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ClaimExpiredRoleBindingReconciliation(f.ctx, r); err == nil {
		t.Fatal("a live execution grant was treated as expired")
	}
	deadline, _ := time.Parse(time.RFC3339, p.ExpiresAt)
	time.Sleep(max(time.Until(deadline)+10*time.Millisecond, 0))
	if err := f.store.RecordRoleBindingInstallation(f.ctx, r); err == nil {
		t.Fatal("expired unacknowledged receipt was accepted without fresh readback")
	}
	artifact, err := f.store.ClaimExpiredRoleBindingReconciliation(f.ctx, r)
	if err != nil || !bytes.Equal(artifact, preview.Compilation) {
		t.Fatalf("read-only reconciliation lost its immutable publication: %v", err)
	}
	sign := func(state domain.RoleBindingObservationState, stamp time.Time, key ed25519.PrivateKey) domain.SignedRoleBindingObservation {
		t.Helper()
		digest := r.Installation.ObservedDigest
		if state == domain.RoleBindingNativeConflicted {
			digest = digestBytes([]byte("external-native-change"))
		}
		sample, err := domain.SignRoleBindingObservation(domain.RoleBindingObservation{SchemaVersion: domain.RoleBindingObservationVersion, Installation: r, State: state, NativeDigest: digest, ObservedAt: stamp.UTC().Format(time.RFC3339Nano)}, key)
		if err != nil {
			t.Fatal(err)
		}
		return sample
	}
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	for _, sample := range []domain.SignedRoleBindingObservation{
		sign(domain.RoleBindingNativeMatched, time.Now(), wrong),
		sign(domain.RoleBindingNativeConflicted, time.Now(), f.signing),
		sign(domain.RoleBindingNativeMatched, deadline.Add(-time.Second), f.signing),
	} {
		if err := f.store.RecordExpiredRoleBindingReconciliation(f.ctx, sample); err == nil {
			t.Fatal("untrusted, changed or pre-expiry native sample acknowledged installation")
		}
	}
	sample := sign(domain.RoleBindingNativeMatched, time.Now(), f.signing)
	if err := f.store.RecordExpiredRoleBindingReconciliation(f.ctx, sample); err != nil {
		t.Fatal(err)
	}
	current, operation, receipt, watermark := bindingInstallationKeys(f.root, p)
	names := []string{current, operation, receipt, watermark, receipt + "/expiry-reconciliation"}
	read, err := f.primary.Txn(f.ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := transactionReads(read.Responses, len(names))
	if err != nil || rows[2] == nil || rows[3] == nil || rows[4] == nil || rows[2].CreateRevision != rows[3].ModRevision || rows[2].CreateRevision != rows[4].CreateRevision {
		t.Fatalf("original receipt and fresh proof were not acknowledged atomically: %v", err)
	}
	raw, _ := json.Marshal(r)
	if !bytes.Equal(rows[2].Value, raw) || !bytes.Equal(rows[3].Value, raw) || rows[0].ModRevision != rows[1].ModRevision {
		t.Fatal("reconciliation changed the assignment or invented an installation receipt")
	}
	if err := f.store.RecordExpiredRoleBindingReconciliation(f.ctx, sample); err != nil {
		t.Fatalf("exact response-loss retry failed: %v", err)
	}
	replayed, err := f.primary.Get(f.ctx, watermark)
	if err != nil || len(replayed.Kvs) != 1 || replayed.Kvs[0].ModRevision != rows[3].ModRevision {
		t.Fatal("exact retry advanced the confirmed waterline")
	}
	node, err := OpenNodeBlockAuthority(f.ctx, f.authority, f.headKey, f.authorityID, f.head.AuthorityID, f.head.Epoch, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.ReadRoleBindingPlan(f.ctx, f.primary, f.root, p); err == nil {
		t.Fatal("read-only reconciliation re-enabled expired execution")
	}
	if err := f.store.RecordRoleBindingInstallation(f.ctx, r); err != nil {
		t.Fatalf("reconciled original receipt could not be replayed: %v", err)
	}
	if _, err := f.primary.Delete(f.ctx, receipt); err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordExpiredRoleBindingReconciliation(f.ctx, sample); err == nil {
		t.Fatal("missing original receipt history was recreated by replay")
	}
}
