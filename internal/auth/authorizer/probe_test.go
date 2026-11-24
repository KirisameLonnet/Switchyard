package authorizer

import (
	"context"
	"errors"
	"testing"

	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/inventory"
)

const (
	testTenant   = "tenant-a"
	testActor    = "actor-a"
	testResource = "resource-a"
)

type probeFacts struct {
	fence domain.ObservedAuthFence
	epoch domain.TrustedAuthEpoch
	cs    commitpolicy.Snapshot
	rs    policy.Snapshot
	reads int
}

func (p *probeFacts) ReadFence(context.Context, string) (domain.ObservedAuthFence, domain.TrustedAuthEpoch, error) {
	return p.fence, p.epoch, nil
}

func (p *probeFacts) ReadSnapshot(context.Context, domain.AuthFencePreconditions) (commitpolicy.Snapshot, policy.Snapshot, error) {
	p.reads++
	return p.cs, p.rs, nil
}

func testFacts(t *testing.T) *probeFacts {
	t.Helper()
	commit := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: testTenant, Version: "v1", Complete: true,
		Grants: []commitpolicy.Grant{{Actor: testActor, Resource: testResource, Operation: commitpolicy.OperationCommitIntent}}}
	read := policy.Snapshot{Tenant: testTenant, Version: "v1", Complete: true,
		Grants: []policy.Grant{
			{Actor: testActor, Resource: testResource, Operation: policy.OperationInventoryRead},
			{Actor: testActor, Resource: testResource, Operation: controller.IntentReadOperation},
			{Actor: testActor, Resource: "work-policy", Operation: controller.WorkReadOperation},
		}}
	snapshot, err := DescribeSnapshot(1, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	return &probeFacts{
		fence: domain.ObservedAuthFence{Revision: 11, Fence: domain.AuthFence{
			TenantID: testTenant, AuthorityEpoch: "epoch", Generation: 1, Phase: domain.AuthFenceActive, Snapshot: snapshot}},
		epoch: domain.TrustedAuthEpoch{TenantID: testTenant, Epoch: "epoch", Revision: 7},
		cs:    commit, rs: read,
	}
}

func TestAuthorizerAllowsBoundGrants(t *testing.T) {
	facts := testFacts(t)
	a, err := New(facts)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	got, err := a.AuthorizeCommit(ctx, testActor, testTenant, testResource)
	if err != nil {
		t.Fatalf("valid commit grant rejected: %v", err)
	}
	use := domain.AuthUseRequest{TenantID: testTenant, ActorID: testActor, ResourceID: testResource, Operation: controller.CommitIntentOperation}
	if preconditions, err := controller.AuthorizeFenceUse(got.Fence, got.Epoch, use, got.Decision); err != nil ||
		preconditions.FenceRevision != facts.fence.Revision || preconditions.EpochRevision != facts.epoch.Revision {
		t.Fatalf("invalid commit evidence: %+v, %v", preconditions, err)
	}
	if read, err := a.AuthorizeRead(ctx, inventory.Principal{ID: testActor}, testTenant, testResource); err != nil || read != inventory.ReadAllow {
		t.Fatalf("valid inventory read grant rejected: %q, %v", read, err)
	}
	if got, err := a.AuthorizeIntentRead(ctx, testActor, testTenant, testResource); err != nil || got.Decision.Operation != controller.IntentReadOperation {
		t.Fatalf("valid intent read grant rejected: %+v, %v", got, err)
	}
	if got, err := a.AuthorizeWorkRead(ctx, testActor, testTenant, "work-policy"); err != nil || got.Decision.Operation != controller.WorkReadOperation {
		t.Fatalf("valid work read grant rejected: %+v, %v", got, err)
	}
	if got, err := a.AuthorizeWorkRead(ctx, testActor, testTenant, testResource); got != (controller.CommitAuthorization{}) || !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("intent and inventory grants must not authorize a work read: %+v, %v", got, err)
	}
	if got, err := a.AuthorizeCommit(ctx, "other-actor", testTenant, testResource); got != (controller.CommitAuthorization{}) || !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("unknown actor got %+v, %v", got, err)
	}
	if got, err := a.AuthorizeCommit(ctx, testActor, "other-tenant", testResource); got != (controller.CommitAuthorization{}) || !errors.Is(err, controller.ErrAuthorizationUnknown) {
		t.Fatalf("wrong tenant facts returned %+v, %v", got, err)
	}
	if facts.reads != 1 {
		t.Fatalf("want one snapshot read for matching fence and epoch, got %d", facts.reads)
	}
}

func TestAuthorizerRefreshesOnFenceRevisionChange(t *testing.T) {
	facts := testFacts(t)
	a, err := New(facts)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := a.AuthorizeCommit(ctx, testActor, testTenant, testResource); err != nil {
		t.Fatal(err)
	}
	facts.fence.Revision++
	got, err := a.AuthorizeCommit(ctx, testActor, testTenant, testResource)
	if err != nil || got.Fence.Revision != facts.fence.Revision || facts.reads != 2 {
		t.Fatalf("want refreshed revision and snapshot, got %+v, %v, %d reads", got, err, facts.reads)
	}
}

func TestAuthorizerRejectsInvalidFacts(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*probeFacts)
	}{
		{"changed commit grants", func(f *probeFacts) { f.cs.Grants[0].Resource = "other" }},
		{"changed read grants", func(f *probeFacts) { f.rs.Grants[0].Resource = "other" }},
		{"single policy digest", func(f *probeFacts) { f.fence.Fence.Snapshot.PolicyDigest = commitpolicy.PolicyDigest() }},
		{"wrong pg revision", func(f *probeFacts) { f.fence.Fence.Snapshot.PGRevision++ }},
		{"wrong policy version", func(f *probeFacts) { f.fence.Fence.Snapshot.PolicyVersion = "v2" }},
		{"wrong epoch", func(f *probeFacts) { f.epoch.Epoch = "old-epoch" }},
		{"unknown epoch revision", func(f *probeFacts) { f.epoch.Revision = 0 }},
		{"closed fence", func(f *probeFacts) { f.fence.Fence.Phase = domain.AuthFenceTransition }},
		{"mixed snapshot versions", func(f *probeFacts) { f.rs.Version = "v2" }},
		{"incomplete read snapshot", func(f *probeFacts) { f.rs.Complete = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := testFacts(t)
			tc.edit(facts)
			a, err := New(facts)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := a.AuthorizeCommit(context.Background(), testActor, testTenant, testResource); got != (controller.CommitAuthorization{}) || !errors.Is(err, controller.ErrAuthorizationUnknown) {
				t.Fatalf("invalid facts returned %+v, %v", got, err)
			}
		})
	}
}
