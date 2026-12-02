package grantadmin

import (
	"context"
	"errors"
	"testing"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const (
	memberTestTenant = "tenant"
	memberTestEpoch  = "epoch"
	memberTestAdmin  = "ory:v1:admin"
	memberTestNew    = "ory:v1:operator"
)

func TestTenantMembersPersistExactChangeAndResumeClosedFence(t *testing.T) {
	manager, state := newMemberFixture(t)
	ctx := context.Background()
	input := MemberChange{TenantID: memberTestTenant, ExpectedRevision: 1, Username: "operator", Grants: []MemberGrant{
		{ResourceID: "policy-1", Operation: commitpolicy.OperationCommitIntent},
		{ResourceID: "policy-1", Operation: domain.AuthOperationIntentRead},
	}}
	preview, err := manager.Preview(ctx, memberTestAdmin, input)
	if err != nil || preview.Before.ActorID != memberTestNew || len(preview.Before.Grants) != 0 || len(preview.After.Grants) != 2 {
		t.Fatalf("preview = %+v, %v", preview, err)
	}
	if _, err := manager.Preview(ctx, memberTestNew, input); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("ungranted operator preview error = %v", err)
	}
	state.loseApply = true
	if _, err := manager.Submit(ctx, memberTestAdmin, "submit-1", preview.PlanDigest, input); !errors.Is(err, ErrUnknown) || state.fence.Fence.Phase != domain.AuthFenceTransition {
		t.Fatalf("lost apply error = %v, phase = %s", err, state.fence.Fence.Phase)
	}
	changed := input
	changed.Grants = input.Grants[:1]
	if _, err := manager.Submit(ctx, memberTestAdmin, "submit-1", preview.PlanDigest, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("same operation with changed grants error = %v", err)
	}
	// The same grants in a different selection order are the same request.
	input.Grants[0], input.Grants[1] = input.Grants[1], input.Grants[0]
	if revision, err := manager.Submit(ctx, memberTestAdmin, "submit-1", preview.PlanDigest, input); err != nil || revision != 2 || state.applies != 1 {
		t.Fatalf("resume revision = %d, applies = %d, err = %v", revision, state.applies, err)
	}
	if revision, err := manager.Submit(ctx, memberTestAdmin, "submit-1", preview.PlanDigest, input); err != nil || revision != 2 || state.applies != 1 {
		t.Fatalf("completed replay revision = %d, applies = %d, err = %v", revision, state.applies, err)
	}
	if _, err := manager.Submit(ctx, memberTestAdmin, "different-op", preview.PlanDigest, input); !errors.Is(err, ErrConflict) {
		t.Fatalf("obsolete revision error = %v", err)
	}
	list, err := manager.List(ctx, memberTestAdmin, memberTestTenant)
	if err != nil || list.Revision != 2 || len(list.Members) != 2 || len(list.Members[0].Grants) != 2 || len(list.Members[1].Grants) != 2 {
		t.Fatalf("members after one account update = %+v, %v", list, err)
	}
}

func TestTenantMembersRequireActiveAdministratorAndInvalidateRevokedReads(t *testing.T) {
	manager, state := newMemberFixture(t)
	ctx := context.Background()
	remove := MemberChange{TenantID: memberTestTenant, ExpectedRevision: 1, ActorID: memberTestAdmin}
	if _, err := manager.Preview(ctx, memberTestAdmin, remove); !errors.Is(err, ErrLastAdministrator) {
		t.Fatalf("remove last admin error = %v", err)
	}
	add := MemberChange{TenantID: memberTestTenant, ExpectedRevision: 1, Username: "operator", Grants: []MemberGrant{
		{ResourceID: memberTestTenant, Operation: domain.AuthOperationTenantManage},
	}}
	preview, err := manager.Preview(ctx, memberTestAdmin, add)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Submit(ctx, memberTestAdmin, "add-operator", preview.PlanDigest, add); err != nil {
		t.Fatal(err)
	}
	remove.ExpectedRevision = 2
	account := state.accounts[memberTestNew]
	account.State = MemberAccountDisabled
	state.accounts[memberTestNew] = account
	if _, err := manager.Preview(ctx, memberTestAdmin, remove); !errors.Is(err, ErrLastAdministrator) {
		t.Fatalf("disabled grant counted as a viable admin: %v", err)
	}
	account.State = MemberAccountActive
	state.accounts[memberTestNew] = account
	removePreview, err := manager.Preview(ctx, memberTestAdmin, remove)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Submit(ctx, memberTestAdmin, "remove-admin", removePreview.PlanDigest, remove); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Submit(ctx, memberTestAdmin, "add-operator", preview.PlanDigest, add); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("revoked admin read completed result: %v", err)
	}
	list, err := manager.List(ctx, memberTestNew, memberTestTenant)
	if err != nil || len(list.Members) != 1 || list.Members[0].ActorID != memberTestNew {
		t.Fatalf("members after removal = %+v, %v", list, err)
	}
}

type memberFixture struct {
	fence     domain.ObservedAuthFence
	epoch     domain.TrustedAuthEpoch
	commit    commitpolicy.Snapshot
	read      policy.Snapshot
	accounts  map[string]MemberAccount
	prepared  map[string]Prepared
	loseApply bool
	applies   int
}

func newMemberFixture(t *testing.T) (*MemberManager, *memberFixture) {
	t.Helper()
	plan, err := MakePlan(Change{OperationID: "seed", TenantID: memberTestTenant,
		Commit: []commitpolicy.Grant{{Actor: memberTestAdmin, Resource: memberTestTenant, Operation: domain.AuthOperationTenantManage}},
		Read:   []policy.Grant{{Actor: memberTestAdmin, Resource: "inventory-1", Operation: domain.AuthOperationWorkRead}}}, memberTestEpoch, 0, domain.AuthSnapshot{})
	if err != nil {
		t.Fatal(err)
	}
	fixture := &memberFixture{fence: domain.ObservedAuthFence{Revision: 1, Fence: domain.AuthFence{TenantID: memberTestTenant,
		AuthorityEpoch: memberTestEpoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: plan.After}},
		epoch: domain.TrustedAuthEpoch{TenantID: memberTestTenant, Epoch: memberTestEpoch, Revision: 1}, commit: plan.Commit, read: plan.Read,
		accounts: map[string]MemberAccount{memberTestAdmin: {ActorID: memberTestAdmin, Username: "admin", State: MemberAccountActive},
			memberTestNew: {ActorID: memberTestNew, Username: "operator", State: MemberAccountActive}}, prepared: map[string]Prepared{}}
	auth, err := authorizer.New(fixture)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := New(fixture, fixture, memberTestEpoch)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewMemberManager(fixture, fixture, auth, publisher, "realm")
	if err != nil {
		t.Fatal(err)
	}
	return manager, fixture
}

func (f *memberFixture) ReadPreparedGrantChange(_ context.Context, _ string, operation string) (Prepared, bool, error) {
	prepared, ok := f.prepared[operation]
	return prepared, ok, nil
}

func (f *memberFixture) GetLocalMemberAccount(_ context.Context, _, username string) (MemberAccount, error) {
	for _, account := range f.accounts {
		if account.Username == username {
			return account, nil
		}
	}
	return MemberAccount{}, ErrMemberNotFound
}

func (f *memberFixture) ReadLocalMemberAccounts(_ context.Context, _ string, actors []string) (map[string]MemberAccount, error) {
	accounts := map[string]MemberAccount{}
	for _, actor := range actors {
		if account, ok := f.accounts[actor]; ok {
			accounts[actor] = account
		}
	}
	return accounts, nil
}

func (f *memberFixture) ReadFence(context.Context, string) (domain.ObservedAuthFence, domain.TrustedAuthEpoch, error) {
	return f.fence, f.epoch, nil
}

func (f *memberFixture) ReadSnapshot(_ context.Context, pins domain.AuthFencePreconditions) (commitpolicy.Snapshot, policy.Snapshot, error) {
	if pins.FenceRevision != f.fence.Revision || pins.EpochRevision != f.epoch.Revision {
		return commitpolicy.Snapshot{}, policy.Snapshot{}, ErrConflict
	}
	return f.commit, f.read, nil
}

func (*memberFixture) SetInitialGrantFence(context.Context, Plan) error { return ErrInvalid }

func (f *memberFixture) SetGrantFence(_ context.Context, proposal domain.AuthFenceProposal, plan Plan) error {
	if proposal.Preconditions.FenceRevision != f.fence.Revision {
		return ErrConflict
	}
	f.fence.Fence = *proposal.Next
	f.fence.Revision++
	if f.fence.Fence.Phase == domain.AuthFenceActive {
		f.commit, f.read = plan.Commit, plan.Read
	}
	return nil
}

func (f *memberFixture) Prepare(_ context.Context, change Change, epoch string) (Prepared, error) {
	if prepared, ok := f.prepared[change.OperationID]; ok {
		if !prepared.Matches(change, epoch) {
			return Prepared{}, ErrConflict
		}
		return prepared, nil
	}
	plan, err := MakePlan(change, epoch, f.fence.Fence.Generation, f.fence.Fence.Snapshot)
	if err != nil {
		return Prepared{}, err
	}
	prepared := Prepared{Plan: plan, Preparation: uint64(len(f.prepared) + 1)}
	f.prepared[change.OperationID] = prepared
	return prepared, nil
}

func (f *memberFixture) Apply(_ context.Context, prepared Prepared) (domain.AuthSnapshot, error) {
	if f.loseApply {
		f.loseApply = false
		return domain.AuthSnapshot{}, ErrUnknown
	}
	f.applies++
	return prepared.After, nil
}

func (f *memberFixture) Complete(_ context.Context, prepared Prepared) error {
	prepared.Complete = true
	f.prepared[prepared.OperationID] = prepared
	return nil
}
