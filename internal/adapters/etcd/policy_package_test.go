//go:build linux

package etcd

import (
	"bytes"
	"errors"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestPolicyPackageDraftLifecycleAndPublicationFence(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	const actor = "policy-admin"
	fence := publishEnrollmentGrant(t, f, actor)
	initial := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`)
	create := domain.PolicyPackageCreate{TenantID: f.scope.TenantID, OperationID: "new-package", Name: "Home egress"}
	resource := domain.PolicyPackageID(create.TenantID, actor, create.OperationID)
	query := controller.AtomicIntentRead{TenantID: create.TenantID, ResourceID: resource, AuthorizationFence: fence}
	if _, found, err := f.store.LookupPolicyPackage(f.ctx, query); err != nil || found {
		t.Fatalf("unknown package returned: %t, %v", found, err)
	}
	draft, err := f.store.ReservePolicyPackageDraft(f.ctx, actor, fence, create, initial)
	if err != nil || draft.ResourceID != resource || draft.Revision != 1 || draft.PublishedRevision != 0 || !bytes.Equal(draft.Draft, initial) {
		t.Fatalf("draft creation failed: %+v, %v", draft, err)
	}
	publish := controller.AtomicCommit{TenantID: create.TenantID, ResourceID: resource, ActorID: actor, AuthorizationFence: fence}
	keys := keysFor(f.root, publish, 0, "")
	if rows, err := f.primary.Get(f.ctx, keys.current); err != nil || rows.Count != 0 {
		t.Fatalf("saved draft created a published version: %v", err)
	}
	retry, err := f.store.ReservePolicyPackageDraft(f.ctx, actor, fence, create, nil)
	if err != nil || retry.ResourceID != draft.ResourceID || retry.DraftDigest != draft.DraftDigest {
		t.Fatalf("exact retry lost its durable draft: %v", err)
	}
	different := create
	different.Name = "Unrelated request"
	if _, err := f.store.ReservePolicyPackageDraft(f.ctx, actor, fence, different, initial); !errors.Is(err, domain.ErrPolicyPackageOperation) {
		t.Fatalf("same operation ID was reassigned to a different request: %v", err)
	}
	publishedKeys, err := f.store.policyPackagePublicationConditions(f.ctx, publish)
	if err != nil || len(publishedKeys) == 0 {
		t.Fatalf("publication archive comparison unavailable: %v", err)
	}
	newName := "Residential fallback"
	rename := domain.PolicyPackageUpdate{TenantID: query.TenantID, ResourceID: resource, ExpectedRevision: 1, Name: &newName}
	out, err := f.store.UpdatePolicyPackageDraft(f.ctx, actor, fence, rename, controller.CurrentIntentRecord{})
	if err != nil || out.Revision != 2 || out.Name != newName || out.DraftDigest != draft.DraftDigest {
		t.Fatalf("rename lost saved draft: %+v %v", out, err)
	}
	if _, err := f.store.UpdatePolicyPackageDraft(f.ctx, actor, fence, rename, controller.CurrentIntentRecord{}); !errors.Is(err, domain.ErrPolicyPackageRevision) {
		t.Fatalf("stale revision overwrote draft: %v", err)
	}
	archive := domain.PolicyPackageUpdate{TenantID: query.TenantID, ResourceID: resource, ExpectedRevision: 2, Archive: true}
	out, err = f.store.UpdatePolicyPackageDraft(f.ctx, actor, fence, archive, controller.CurrentIntentRecord{})
	if err != nil || out.Revision != 3 || !out.Archived || out.PublishedRevision != 0 {
		t.Fatalf("archive did not retain draft: %+v, %v", out, err)
	}
	alreadyPrepared, err := f.primary.Txn(f.ctx).If(publishedKeys...).Then(clientv3.OpPut(keys.current, "should not write")).Commit()
	if err != nil || alreadyPrepared.Succeeded {
		t.Fatalf("publication mutated archived policy after passing the preflight: %v", err)
	}
	if _, err := f.store.policyPackagePublicationConditions(f.ctx, publish); !errors.Is(err, controller.ErrRevisionConflict) {
		t.Fatalf("archived policy was eligible for new publication: %v", err)
	}
	publish.Precondition = controller.CreateIfAbsent
	publish.Content, publish.RequestID, publish.IdempotencyKey = initial, "stale-publication", "stale-publication"
	publish.Digest = digestRequest(publish)
	if _, err := f.store.CommitIntent(f.ctx, publish); !errors.Is(err, controller.ErrRevisionConflict) {
		t.Fatalf("old commit route bypassed the archive condition: %v", err)
	}
	rename.ExpectedRevision = out.Revision
	if _, err := f.store.UpdatePolicyPackageDraft(f.ctx, actor, fence, rename, controller.CurrentIntentRecord{}); !errors.Is(err, domain.ErrPolicyPackageArchived) {
		t.Fatalf("archived contents remained editable: %v", err)
	}
	history, err := f.primary.Get(f.ctx, policyPackageMetadataKey(f.root, query.TenantID, resource)+"/revisions/", clientv3.WithPrefix())
	if err != nil || history.Count != 3 {
		t.Fatalf("archive lost historical draft revisions: %v", err)
	}

	create.OperationID = "package-with-publication"
	second, err := f.store.ReservePolicyPackageDraft(f.ctx, actor, fence, create, initial)
	if err != nil {
		t.Fatal(err)
	}
	publish.ResourceID, publish.RequestID, publish.IdempotencyKey = second.ResourceID, "publish-config", "publish-config"
	publish.Digest = digestRequest(publish)
	if result, err := f.store.CommitIntent(f.ctx, publish); err != nil || result.Revision != 1 {
		t.Fatalf("first published configuration failed: %+v, %v", result, err)
	}
	archive.ResourceID, archive.ExpectedRevision = second.ResourceID, second.Revision
	publish.Precondition = controller.UpdateRevision
	for revision := uint64(2); revision <= 3; revision++ {
		publish.ExpectedRevision = revision - 1
		publish.Content = append(bytes.Clone(initial), bytes.Repeat([]byte(" "), int(revision))...)
		if revision == 2 {
			publish.RequestID, publish.IdempotencyKey = "publication-2", "publication-2"
		} else {
			publish.RequestID, publish.IdempotencyKey = "publication-3", "publication-3"
		}
		publish.Digest = digestRequest(publish)
		if result, err := f.store.CommitIntent(f.ctx, publish); err != nil || result.Revision != revision {
			t.Fatalf("publish %d: %+v %v", revision, result, err)
		}
	}
	// Indexless intermediate data was written by releases before Work indexes.
	keys = keysFor(f.root, publish, 2, "")
	if _, err := f.primary.Delete(f.ctx, keys.workIndex); err != nil {
		t.Fatal(err)
	}
	query.ResourceID = second.ResourceID
	if got, found, err := f.store.LookupIntentRevision(f.ctx, query, 2); err != nil || !found || got.Revision != 2 ||
		!bytes.Equal(got.Content, append(bytes.Clone(initial), ' ', ' ')) {
		t.Fatalf("exact historical intent failed: %+v, %t, %v", got, found, err)
	}
	if _, found, err := f.store.LookupIntentRevision(f.ctx, query, 4); err != nil || found {
		t.Fatalf("future revision returned a publication: %t, %v", found, err)
	}
	reference := domain.RoleBindingPolicy{TenantID: query.TenantID, ResourceID: second.ResourceID, Revision: 3, Digest: digestBytes(publish.Content)}
	publish.PolicyReadFence = fence
	_, bindPins, err := f.store.readBindingPolicy(f.ctx, publish, reference)
	if err != nil {
		t.Fatal(err)
	}
	archived, err := f.store.UpdatePolicyPackageDraft(f.ctx, actor, fence, archive, controller.CurrentIntentRecord{})
	if err != nil || !archived.Archived || archived.PublishedRevision != 3 {
		t.Fatalf("archive published policy: %+v, %v", archived, err)
	}
	replayed, err := f.store.UpdatePolicyPackageDraft(f.ctx, actor, fence, archive, controller.CurrentIntentRecord{})
	if err != nil || !replayed.Archived || replayed.Revision != archived.Revision {
		t.Fatalf("archive retry changed the result: %+v %v", replayed, err)
	}
	if _, found, err := f.store.LookupIntentRevision(f.ctx, query, 3); err != nil || !found {
		t.Fatalf("archive hid published history: %t, %v", found, err)
	}
	if _, _, err := f.store.readBindingPolicy(f.ctx, publish, reference); !errors.Is(err, controller.ErrPlanConflict) {
		t.Fatalf("new binding accepted archived policy: %v", err)
	}
	concurrent, err := f.primary.Txn(f.ctx).If(bindPins...).Then(clientv3.OpPut("/test-unsafe-policy-binding", "bad")).Commit()
	if err != nil || concurrent.Succeeded {
		t.Fatalf("binding prepared before archive could publish: %v", err)
	}
	if _, err := f.primary.Delete(f.ctx, keys.version); err != nil {
		t.Fatal(err)
	}
	if _, found, err := f.store.LookupIntentRevision(f.ctx, query, 2); !errors.Is(err, controller.ErrOutcomeUnknown) || found {
		t.Fatalf("missing historical evidence was not rejected: %t, %v", found, err)
	}
}
