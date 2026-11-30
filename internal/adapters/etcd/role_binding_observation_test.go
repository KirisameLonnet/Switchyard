package etcd

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func bindingWorkQuery(t *testing.T, f inventoryAuthorityFixture, r domain.SignedRoleBindingInstallation) (*controller.WorkQueryService, controller.WorkQueryRequest) {
	t.Helper()
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	query, err := controller.NewWorkQueryService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	p := r.Installation.Permit
	return query, controller.WorkQueryRequest{TenantID: p.TenantID, ResourceID: p.ResourceID, ActorID: "owner", WorkID: p.WorkID}
}

func verifyBindingWorkUnknown(t *testing.T, f inventoryAuthorityFixture, r domain.SignedRoleBindingInstallation) {
	t.Helper()
	query, request := bindingWorkQuery(t, f, r)
	row, err := query.Get(f.ctx, request)
	if err != nil || row.RoleBindingInstallation == nil || row.RoleBindingInstallation.Phase != domain.RoleBindingWorkUnknown {
		t.Fatalf("missing receipt history was not unknown: %+v %v", row.RoleBindingInstallation, err)
	}
}

func verifyBindingWorkObservations(t *testing.T, f inventoryAuthorityFixture, r domain.SignedRoleBindingInstallation) {
	t.Helper()
	query, request := bindingWorkQuery(t, f, r)
	check := func(health domain.RoleBindingNativeHealth) {
		t.Helper()
		row, err := query.Get(f.ctx, request)
		s := row.RoleBindingInstallation
		if err != nil || s == nil || row.Installation != nil || s.Phase != domain.RoleBindingWorkConfirmed || s.DesiredRevision != r.Installation.Permit.TargetRevision ||
			s.AssignedRevision != s.DesiredRevision || s.ConfirmedRevision != s.DesiredRevision || s.ReceiptDigest != r.Digest() || s.NativeHealth != health {
			t.Fatalf("binding Work status: %+v %v", s, err)
		}
	}
	check(domain.RoleBindingHealthUnobserved)
	request.ActorID = "writer-only"
	if _, err := query.Get(f.ctx, request); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("write grant exposed installation/health: %v", err)
	}
	request.ActorID = "owner"
	artifact, err := f.store.ClaimRoleBindingObservation(f.ctx, r)
	if err != nil || digestBytes(artifact) != r.Installation.Permit.ArtifactDigest {
		t.Fatalf("read-only observation artifact: %v", err)
	}
	at := time.Now().UTC().Add(-time.Second)
	makeSample := func(state domain.RoleBindingObservationState, digest string, stamp time.Time) domain.SignedRoleBindingObservation {
		t.Helper()
		s, err := domain.SignRoleBindingObservation(domain.RoleBindingObservation{SchemaVersion: domain.RoleBindingObservationVersion, Installation: r, State: state, NativeDigest: digest, ObservedAt: stamp.Format(time.RFC3339Nano)}, f.signing)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	matched := makeSample(domain.RoleBindingNativeMatched, r.Installation.ObservedDigest, at)
	if err := f.store.RecordRoleBindingObservation(f.ctx, matched); err != nil {
		t.Fatal(err)
	}
	check(domain.RoleBindingHealthFresh)
	key := bindingObservationKey(f.root, r.Installation.Permit)
	before, err := f.primary.Get(f.ctx, key)
	if err != nil || len(before.Kvs) != 1 {
		t.Fatal(err)
	}
	if err := f.store.RecordRoleBindingObservation(f.ctx, matched); err != nil {
		t.Fatal(err)
	}
	after, err := f.primary.Get(f.ctx, key)
	if err != nil || len(after.Kvs) != 1 || after.Kvs[0].ModRevision != before.Kvs[0].ModRevision {
		t.Fatal("duplicate native observation refreshed its time/revision")
	}
	conflict := makeSample(domain.RoleBindingNativeConflicted, digestBytes([]byte("external-native-change")), at.Add(time.Nanosecond))
	if err := f.store.RecordRoleBindingObservation(f.ctx, conflict); err != nil {
		t.Fatal(err)
	}
	check(domain.RoleBindingHealthConflicted)
	if err := f.store.RecordRoleBindingObservation(f.ctx, matched); err != nil {
		t.Fatal(err)
	}
	check(domain.RoleBindingHealthConflicted)
	unknown := makeSample(domain.RoleBindingNativeUnknown, "", at.Add(2*time.Nanosecond))
	if err := f.store.RecordRoleBindingObservation(f.ctx, unknown); err != nil {
		t.Fatal(err)
	}
	check(domain.RoleBindingHealthUnknown)
	for _, stamp := range []time.Time{time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Minute)} {
		if err := f.store.RecordRoleBindingObservation(f.ctx, makeSample(domain.RoleBindingNativeMatched, r.Installation.ObservedDigest, stamp)); err == nil {
			t.Fatal("stale/future signed observation was accepted")
		}
	}
	restored := makeSample(domain.RoleBindingNativeMatched, r.Installation.ObservedDigest, at.Add(3*time.Nanosecond))
	if err := f.store.RecordRoleBindingObservation(f.ctx, restored); err != nil {
		t.Fatal(err)
	}
	check(domain.RoleBindingHealthFresh)
	// A restored persisted observation can be stale. Its authentic exact
	// replay remains read-only and must not renew the old measurement time.
	stale := makeSample(domain.RoleBindingNativeMatched, r.Installation.ObservedDigest, time.Now().UTC().Add(-time.Minute))
	raw, _ := json.Marshal(stale)
	if _, err := f.primary.Delete(f.ctx, key+"/history/", clientv3.WithPrefix()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(key, string(raw)), clientv3.OpPut(key+"/history/"+digestBytes(raw), string(raw))).Commit(); err != nil {
		t.Fatal(err)
	}
	check(domain.RoleBindingHealthStale)
	if err := f.store.RecordRoleBindingObservation(f.ctx, stale); err != nil {
		t.Fatalf("stale historical read-only replay: %v", err)
	}
	check(domain.RoleBindingHealthStale)
	if err := f.store.RecordRoleBindingObservation(f.ctx, makeSample(domain.RoleBindingNativeMatched, r.Installation.ObservedDigest, time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	check(domain.RoleBindingHealthFresh)
	if err := f.store.RecordRoleBindingObservation(f.ctx, matched); err == nil {
		t.Fatal("observation beyond the bounded replay history was accepted")
	}
	retained, err := f.primary.Get(f.ctx, key+"/history/", clientv3.WithPrefix())
	if err != nil || len(retained.Kvs) > 2 {
		t.Fatal("periodic observation history was not bounded")
	}
}
