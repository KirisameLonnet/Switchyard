package etcd

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestObjectLibraryAuthorityPreviewCommitReplayAndCAS(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	const libraryA, tenantB = "对象/α", "tenant-b"
	const editorWithoutLibrary = "policy-only"
	policyCreate := domain.PolicyPackageCreate{TenantID: f.scope.TenantID, Name: "Required services", OperationID: "service-policy"}
	policyResource := domain.PolicyPackageID(f.scope.TenantID, "owner-a", policyCreate.OperationID)
	createB := domain.ObjectLibraryCreate{TenantID: tenantB, Name: "equipment-β", OperationID: "create-from-empty"}
	libraryB := createB.LibraryID("owner-b")
	resourceA := domain.ObjectLibraryResourceID(f.scope.TenantID, libraryA)
	resourceB := domain.ObjectLibraryResourceID(tenantB, libraryB)
	publishGrants := func(tenant, resource, actor string, generation uint64, allowCommit bool) {
		t.Helper()
		commit := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: tenant, Version: time.Now().UTC().Format(time.RFC3339Nano), Complete: true, Grants: []commitpolicy.Grant{}}
		if allowCommit {
			commit.Grants = append(commit.Grants, commitpolicy.Grant{Actor: actor, Resource: resource, Operation: controller.CommitIntentOperation})
		}
		if tenant == tenantB {
			commit.Grants = append(commit.Grants, commitpolicy.Grant{Actor: actor, Resource: tenant, Operation: domain.AuthOperationTenantManage})
		} else {
			commit.Grants = append(commit.Grants, commitpolicy.Grant{Actor: actor, Resource: policyResource, Operation: controller.CommitIntentOperation},
				commitpolicy.Grant{Actor: editorWithoutLibrary, Resource: policyResource, Operation: controller.CommitIntentOperation})
		}
		commit.Schema = commitpolicy.SchemaForGrants(commit.Grants)
		read := policy.Snapshot{Tenant: tenant, Version: commit.Version, Complete: true, Grants: []policy.Grant{}}
		for _, operation := range []string{controller.IntentReadOperation, controller.WorkReadOperation, controller.WorkArtifactReadOperation} {
			read.Grants = append(read.Grants, policy.Grant{Actor: actor, Resource: resource, Operation: operation})
		}
		descriptor, err := authorizer.DescribeSnapshot(generation, commit, read)
		if err != nil {
			t.Fatal(err)
		}
		fence := domain.AuthFence{TenantID: tenant, AuthorityEpoch: f.head.Epoch, Generation: generation, Phase: domain.AuthFenceActive, Snapshot: descriptor}
		keys := keysFor(f.root, controller.AtomicCommit{TenantID: tenant}, 0, "")
		prefix := f.root + "/tenants/" + component(tenant) + "/auth/snapshots/"
		if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, string(encode(fence))), clientv3.OpPut(keys.epoch, f.head.Epoch), clientv3.OpPut(prefix+"commit-intent", string(encode(commit))), clientv3.OpPut(prefix+"inventory-read", string(encode(read)))).Commit(); err != nil {
			t.Fatal(err)
		}
	}
	publishGrants(f.scope.TenantID, resourceA, "owner-a", 1, true)
	publishGrants(tenantB, resourceB, "owner-b", 1, true)
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	first, err := controller.NewCommitService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	secondStore, err := NewFencedCommitStore(f.ctx, f.primary, f.root, f.store.writer, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := controller.NewCommitService(secondStore, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.GetObjectLibrary(f.ctx, controller.ObjectLibraryReadRequest{TenantID: f.scope.TenantID, LibraryID: libraryA, ActorID: "owner-a"}); !errors.Is(err, controller.ErrIntentNotFound) {
		t.Fatalf("proven initial object absence: %v", err)
	}
	feed := []byte("192.0.2.0/24\n2001:db8:4::/64\n")
	pin, err := compiler.NormalizeIPRuleSource(f.scope.TenantID, domain.IPRuleSourceVersion{SourceID: "feed-a", GroupID: "imported", Format: compiler.IPRuleSourceFormat,
		UpstreamVersion: "upstream-1", UpstreamDigest: digestBytes(feed), ImportedAt: "2026-12-01T00:00:00Z"}, feed)
	if err != nil {
		t.Fatal(err)
	}
	registration := domain.ObjectLibrarySourcesRegistration{SchemaVersion: domain.ObjectLibrarySourcesVersion, TenantID: f.scope.TenantID, LibraryID: libraryA, Generation: 1,
		Sources: domain.IPRuleSourceSnapshot{SchemaVersion: compiler.IPRuleSourcesCompileSchema, TenantID: f.scope.TenantID, Sources: []domain.IPRuleSourceVersion{pin}}}
	prefix := netip.MustParsePrefix("203.0.113.0/24")
	service := domain.LibraryServiceGroup{ID: "https", Name: "Web access", Protocols: []uint16{6, 17},
		DestinationPorts: []domain.LibraryServicePort{{First: 443, Last: 443}}}
	library := domain.ObjectLibraryIntent{SchemaVersion: domain.ObjectLibraryIntentVersion, TenantID: f.scope.TenantID, LibraryID: libraryA,
		AddressGroups: []domain.LibraryAddressGroup{{ID: "manually-authored", Members: []domain.LibraryAddressMember{{ID: "prefix-a", Prefix: &prefix}}}},
		RuleSources:   []domain.LibraryRuleSource{{SourceID: pin.SourceID, GroupID: pin.GroupID, UpstreamVersion: pin.UpstreamVersion, UpstreamDigest: pin.UpstreamDigest}},
		ServiceGroups: []domain.LibraryServiceGroup{service}}
	manual, mirrored := "manually-authored", "imported"
	library.AddressGroups = append(library.AddressGroups, domain.LibraryAddressGroup{ID: "composite", Members: []domain.LibraryAddressMember{
		{ID: "a", GroupID: &manual}, {ID: "b", GroupID: &mirrored}}})
	previewRequest := controller.PreviewIntentRequest{TenantID: f.scope.TenantID, ResourceID: resourceA, ActorID: "owner-a", CreateIfAbsent: true, Candidate: encode(library)}
	if _, err := first.PreviewObjectLibrary(f.ctx, previewRequest); !errors.Is(err, controller.ErrPlanConflict) {
		t.Fatalf("unregistered sources became implicitly empty: %v", err)
	}
	if err := f.store.RegisterObjectLibrarySources(f.ctx, encode(registration)); err != nil {
		t.Fatal(err)
	}
	readSources := controller.CurrentIntentRequest{TenantID: f.scope.TenantID, ResourceID: resourceA, ActorID: "owner-a"}
	catalog, err := first.GetObjectLibrarySources(f.ctx, readSources)
	if err != nil || catalog.LibraryID != libraryA || catalog.Generation != 1 || len(catalog.Sources.Sources) != 1 || catalog.Sources.Sources[0].UpstreamDigest != pin.UpstreamDigest {
		t.Fatalf("authorized unpublished library source catalog: %+v %v", catalog, err)
	}
	readSources.ActorID = "owner-b"
	if _, err := first.GetObjectLibrarySources(f.ctx, readSources); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("source catalog disclosed another actor's resource: %v", err)
	}
	sourceKey := objectLibrarySourcesKey(keysFor(f.root, controller.AtomicCommit{TenantID: f.scope.TenantID, ResourceID: resourceA}, 0, ""))
	before, err := f.primary.Get(f.ctx, sourceKey)
	if err != nil || len(before.Kvs) != 1 {
		t.Fatal("missing registered source")
	}
	if err := secondStore.RegisterObjectLibrarySources(f.ctx, encode(registration)); err != nil {
		t.Fatalf("source registration exact retry: %v", err)
	}
	after, _ := f.primary.Get(f.ctx, sourceKey)
	if len(after.Kvs) != 1 || after.Kvs[0].ModRevision != before.Kvs[0].ModRevision {
		t.Fatal("source registration retry rewrote its generation")
	}
	preview, err := first.PreviewObjectLibrary(f.ctx, previewRequest)
	if err != nil || preview.InputGeneration != 1 {
		t.Fatalf("object preview: %v", err)
	}
	request := controller.CommitRequest{TenantID: f.scope.TenantID, ResourceID: resourceA, ActorID: "owner-a", RequestID: "create-object", IdempotencyKey: "create-object", Precondition: controller.CreateIfAbsent, Content: previewRequest.Candidate, PlanHash: preview.PlanHash}
	created, err := first.SubmitObjectLibrary(f.ctx, request)
	if err != nil || created.Revision != 1 {
		t.Fatalf("create object: %+v %v", created, err)
	}
	request.RequestID = "transport-retry"
	if replay, err := second.SubmitObjectLibrary(f.ctx, request); err != nil || replay != created {
		t.Fatalf("second controller exact retry: %+v %v", replay, err)
	}
	readRequest := controller.ObjectLibraryReadRequest{TenantID: f.scope.TenantID, LibraryID: libraryA, ActorID: "owner-a"}
	current, err := second.GetObjectLibrary(f.ctx, readRequest)
	if err != nil || current.Revision != 1 || current.Digest != digestBytes(request.Content) {
		t.Fatalf("current object provenance: %+v %v", current, err)
	}
	if _, err := second.GetObjectLibrary(f.ctx, controller.ObjectLibraryReadRequest{TenantID: f.scope.TenantID, LibraryID: libraryA, ActorID: "owner-b"}); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("foreign tenant actor read objects: %v", err)
	}
	workService, err := controller.NewWorkQueryService(secondStore, auth)
	if err != nil {
		t.Fatal(err)
	}
	workRequest := controller.WorkQueryRequest{TenantID: f.scope.TenantID, ResourceID: resourceA, ActorID: "owner-a", WorkID: created.WorkID}
	work, err := workService.GetArtifact(f.ctx, workRequest)
	if err != nil || work.Artifact == nil || work.Revision != created.Revision || work.RoleBindingInstallation != nil || work.Installation != nil {
		t.Fatalf("configuration Work: %+v %v", work, err)
	}
	if plan, err := compiler.VerifyObjectLibraryRelease(work.Artifact.Content, f.scope.TenantID, resourceA, preview.PlanHash); err != nil || plan.Reference().Digest != current.Digest {
		t.Fatalf("Work did not pin exact object revision: %v", err)
	}
	if schedule, err := f.store.ReconcileRoutedResource(f.ctx, RoutedResourceScope{TenantID: f.scope.TenantID, ResourceID: resourceA}); err != nil || schedule.Unfinished != 0 || schedule.Blocked != 0 {
		t.Fatalf("configuration was scheduled as a native route: %+v %v", schedule, err)
	}
	groupRef := domain.PolicyServiceGroup{TenantID: f.scope.TenantID, LibraryID: libraryA, Revision: current.Revision, Digest: current.Digest, Definition: service}
	candidate := func(group domain.PolicyServiceGroup) []byte {
		return encode(map[string]any{
			"schemaVersion": compiler.IntentSnapshotSchemaVersion, "tenantId": group.TenantID,
			"defaultAction": map[string]string{"kind": "block"}, "addressGroups": []any{},
			"rules": []any{map[string]any{"id": "https-only", "order": 0,
				"match": map[string]any{"serviceGroup": group}, "action": map[string]string{"kind": "block"}}},
		})
	}
	policyCommit := controller.AtomicCommit{TenantID: f.scope.TenantID, ResourceID: policyResource, ActorID: "owner-a"}
	granted, err := auth.AuthorizeCommit(f.ctx, policyCommit.ActorID, policyCommit.TenantID, policyCommit.ResourceID)
	if err != nil {
		t.Fatal(err)
	}
	policyCommit.AuthorizationFence, err = controller.AuthorizeFenceUse(granted.Fence, granted.Epoch, domain.AuthUseRequest{
		TenantID: policyCommit.TenantID, ResourceID: policyCommit.ResourceID, ActorID: policyCommit.ActorID, Operation: controller.CommitIntentOperation,
	}, granted.Decision)
	if err != nil {
		t.Fatal(err)
	}
	// Linked address groups must equal the pinned library version.
	linked := func(revision uint64, digest, prefixValue string, members []string, withChildren bool) []byte {
		pin := domain.PolicyLibraryPin{TenantID: f.scope.TenantID, LibraryID: libraryA, Revision: revision, Digest: digest}
		rows := map[string]any{
			"a": map[string]any{"id": "a", "group": map[string]string{"tenantId": f.scope.TenantID, "groupId": manual}},
			"b": map[string]any{"id": "b", "group": map[string]string{"tenantId": f.scope.TenantID, "groupId": mirrored}},
		}
		ordered := []any{}
		for _, id := range members {
			ordered = append(ordered, rows[id])
		}
		groups := []any{map[string]any{"tenantId": f.scope.TenantID, "id": "composite", "library": pin, "members": ordered}}
		if withChildren {
			groups = append(groups,
				map[string]any{"tenantId": f.scope.TenantID, "id": manual, "library": pin, "members": []any{map[string]any{"id": "prefix-a", "prefix": prefixValue}}},
				map[string]any{"tenantId": f.scope.TenantID, "id": mirrored, "members": []any{map[string]any{"id": "m", "prefix": "192.0.2.0/24"}}})
		}
		return encode(map[string]any{"schemaVersion": compiler.IntentSnapshotSchemaVersion, "tenantId": f.scope.TenantID,
			"defaultAction": map[string]string{"kind": "block"}, "addressGroups": groups, "rules": []any{}})
	}
	for name, tc := range map[string]struct {
		content []byte
		valid   bool
	}{
		"reordered members": {linked(current.Revision, current.Digest, prefix.String(), []string{"b", "a"}, true), true},
		"changed prefix":    {linked(current.Revision, current.Digest, "198.18.0.0/24", []string{"a", "b"}, true), false},
		"removed member":    {linked(current.Revision, current.Digest, prefix.String(), []string{"a"}, true), false},
		"missing nested":    {linked(current.Revision, current.Digest, prefix.String(), []string{"a", "b"}, false), false},
		"wrong digest":      {linked(current.Revision, strings.Repeat("a", 64), prefix.String(), []string{"a", "b"}, true), false},
		"wrong revision":    {linked(current.Revision+1, current.Digest, prefix.String(), []string{"a", "b"}, true), false},
	} {
		commit := policyCommit
		commit.Content = tc.content
		guards, err := f.store.pinPolicyLibraryGroups(f.ctx, commit)
		if tc.valid && (err != nil || len(guards) != 1) || !tc.valid && !errors.Is(err, domain.ErrPolicyPackageInvalid) {
			t.Fatalf("%s: %d guards, %v", name, len(guards), err)
		}
	}
	forged := groupRef
	forged.Definition.DestinationPorts = []domain.LibraryServicePort{{First: 22, Last: 22}}
	if _, err := f.store.ReservePolicyPackageDraft(f.ctx, policyCommit.ActorID, policyCommit.AuthorizationFence, policyCreate, candidate(forged)); !errors.Is(err, domain.ErrPolicyPackageInvalid) {
		t.Fatalf("forged service definition reached the draft: %v", err)
	}
	saved, err := f.store.ReservePolicyPackageDraft(f.ctx, policyCommit.ActorID, policyCommit.AuthorizationFence, policyCreate, candidate(groupRef))
	if err != nil || saved.ResourceID != policyResource {
		t.Fatalf("authorized service reference could not be saved: %+v %v", saved, err)
	}
	policyCommit.Content = candidate(groupRef)
	denied := policyCommit
	denied.ActorID = editorWithoutLibrary
	if _, err := f.store.PreviewCompilation(f.ctx, denied); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("policy writer without library read was allowed to use the reference: %v", err)
	}
	// The console allocates a different tenant's empty library without
	// manufacturing a configuration publication or bypassing source pins.
	manage, err := auth.AuthorizeTenantManage(f.ctx, "owner-b", tenantB)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := controller.AuthorizeFenceUse(manage.Fence, manage.Epoch, domain.AuthUseRequest{TenantID: tenantB,
		ResourceID: tenantB, ActorID: "owner-b", Operation: domain.AuthOperationTenantManage}, manage.Decision)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReserveObjectLibrary(f.ctx, "owner-b", pins, createB); err != nil {
		t.Fatal(err)
	}
	queryB := controller.AtomicIntentRead{TenantID: tenantB, ResourceID: resourceB, AuthorizationFence: pins}
	if metadata, found, err := f.store.LookupObjectLibraryMetadata(f.ctx, queryB); err != nil || !found || metadata.Name != createB.Name || metadata.Revision != 1 {
		t.Fatalf("created library metadata: %+v, %t, %v", metadata, found, err)
	}
	if _, err := second.GetObjectLibrary(f.ctx, controller.ObjectLibraryReadRequest{TenantID: tenantB, LibraryID: libraryB, ActorID: "owner-b"}); !errors.Is(err, controller.ErrIntentNotFound) {
		t.Fatalf("console creation wrote a configuration: %v", err)
	}
	otherSources, err := f.store.LookupObjectLibrarySources(f.ctx, queryB)
	if err != nil || otherSources.Generation != 1 || otherSources.Sources.Sources == nil || len(otherSources.Sources.Sources) != 0 {
		t.Fatalf("explicit empty sources: %+v %v", otherSources, err)
	}
	rename := domain.ObjectLibraryRename{ObjectLibraryScope: domain.ObjectLibraryScope{TenantID: tenantB, LibraryID: libraryB}, Name: "New equipment", ExpectedRevision: 1, OperationID: "rename-equipment"}
	if metadata, err := f.store.RenameObjectLibrary(f.ctx, "owner-b", pins, rename); err != nil || metadata.Revision != 2 || metadata.Name != rename.Name {
		t.Fatalf("rename library: %+v %v", metadata, err)
	}
	if metadata, err := f.store.RenameObjectLibrary(f.ctx, "owner-b", pins, rename); err != nil || metadata.Revision != 2 {
		t.Fatalf("rename replay: %+v %v", metadata, err)
	}
	if err := f.store.ReserveObjectLibrary(f.ctx, "owner-b", pins, createB); err != nil {
		t.Fatalf("creation replay after rename: %v", err)
	}
	changedCreate := createB
	changedCreate.Name = "Another library"
	if err := f.store.ReserveObjectLibrary(f.ctx, "owner-b", pins, changedCreate); !errors.Is(err, domain.ErrObjectLibraryOperation) {
		t.Fatalf("changed create request accepted: %v", err)
	}
	other := library
	other.TenantID, other.LibraryID = tenantB, libraryB
	otherPreview := controller.PreviewIntentRequest{TenantID: tenantB, ResourceID: resourceB, ActorID: "owner-b", CreateIfAbsent: true, Candidate: encode(other)}
	if _, err := second.PreviewObjectLibrary(f.ctx, otherPreview); !errors.Is(err, controller.ErrPlanRejected) {
		t.Fatalf("second tenant inherited the first source: %v", err)
	}
	other.RuleSources, other.AddressGroups = []domain.LibraryRuleSource{}, library.AddressGroups[:1]
	otherPreview.Candidate = encode(other)
	otherPlan, err := second.PreviewObjectLibrary(f.ctx, otherPreview)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.SubmitObjectLibrary(f.ctx, controller.CommitRequest{TenantID: tenantB, ResourceID: resourceB, ActorID: "owner-b", RequestID: "create-other", IdempotencyKey: "create-other", Precondition: controller.CreateIfAbsent, Content: otherPreview.Candidate, PlanHash: otherPlan.PlanHash}); err != nil {
		t.Fatal(err)
	}
	// The source generation itself changes the hash even if all bytes match.
	library.ServiceGroups = []domain.LibraryServiceGroup{forged.Definition}
	prefix = netip.MustParsePrefix("198.51.100.0/24")
	previewRequest.CreateIfAbsent, previewRequest.ExpectedRevision, previewRequest.Candidate = false, 1, encode(library)
	oldPreview, err := second.PreviewObjectLibrary(f.ctx, previewRequest)
	if err != nil {
		t.Fatal(err)
	}
	registration.Generation = 2
	if err := f.store.RegisterObjectLibrarySources(f.ctx, encode(registration)); err != nil {
		t.Fatal(err)
	}
	update := controller.CommitRequest{TenantID: f.scope.TenantID, ResourceID: resourceA, ActorID: "owner-a", RequestID: "update-object", IdempotencyKey: "stale-object-preview", Precondition: controller.UpdateRevision, ExpectedRevision: 1, Content: previewRequest.Candidate, PlanHash: oldPreview.PlanHash}
	if _, err := second.SubmitObjectLibrary(f.ctx, update); !errors.Is(err, controller.ErrPlanConflict) {
		t.Fatalf("stale source generation preview committed: %v", err)
	}
	fresh, err := second.PreviewObjectLibrary(f.ctx, previewRequest)
	if err != nil || fresh.PlanHash == oldPreview.PlanHash || fresh.InputGeneration != 2 {
		t.Fatalf("fresh source generation not pinned: %v", err)
	}
	update.PlanHash = fresh.PlanHash
	type outcome struct {
		result  controller.CommitResult
		request controller.CommitRequest
		err     error
	}
	results := make(chan outcome, 2)
	for index, service := range []*controller.CommitService{first, second} {
		candidate := update
		candidate.IdempotencyKey = []string{"concurrent-a", "concurrent-b"}[index]
		go func() {
			result, err := service.SubmitObjectLibrary(f.ctx, candidate)
			results <- outcome{result, candidate, err}
		}()
	}
	wins, conflicts := 0, 0
	var winner outcome
	for range 2 {
		result := <-results
		if result.err == nil && result.result.Revision == 2 {
			wins++
			winner = result
		} else if errors.Is(result.err, controller.ErrRevisionConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected concurrent result: %+v", result)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("object CAS lost isolation: %d wins %d conflicts", wins, conflicts)
	}
	// A new library revision changed the port, while the saved policy
	// retains its exact older definition and remains publishable.
	if _, err := f.store.PreviewCompilation(f.ctx, policyCommit); err != nil {
		t.Fatalf("valid existing reference became stale on library publication: %v", err)
	}
	policyCommit.Precondition, policyCommit.RequestID, policyCommit.IdempotencyKey = controller.CreateIfAbsent, "publish-service-policy", "publish-service-policy"
	policyCommit.Digest = digestRequest(policyCommit)
	if published, err := f.store.CommitIntent(f.ctx, policyCommit); err != nil || published.Revision != 1 {
		t.Fatalf("unable to publish a policy referencing the original service version: %+v %v", published, err)
	}
	// Old imported versions remain readable in committed revisions. They do
	// not silently pass a new preview after their trusted source advances.
	registration.Generation, registration.Sources.Sources[0].UpstreamVersion = 3, "upstream-2"
	if err := f.store.RegisterObjectLibrarySources(f.ctx, encode(registration)); err != nil {
		t.Fatal(err)
	}
	previewRequest.ExpectedRevision = 2
	if _, err := first.PreviewObjectLibrary(f.ctx, previewRequest); !errors.Is(err, controller.ErrPlanRejected) {
		t.Fatalf("unavailable old upstream version was silently replaced: %v", err)
	}
	if replay, err := first.SubmitObjectLibrary(f.ctx, winner.request); err != nil || replay != winner.result {
		t.Fatalf("accepted historical replay revalidated current source: %+v %v", replay, err)
	}
	if current, err := first.GetObjectLibrary(f.ctx, readRequest); err != nil || current.Revision != 2 {
		t.Fatalf("source advance replaced committed objects: %+v %v", current, err)
	}
	publishGrants(f.scope.TenantID, resourceA, "owner-a", 2, false)
	if _, err := second.SubmitObjectLibrary(f.ctx, winner.request); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("revoked commit privilege replayed historical objects: %v", err)
	}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: f.scope.TenantID, ResourceID: resourceA}, winner.result.Revision, winner.result.WorkID)
	if _, err := f.primary.Delete(f.ctx, keys.version); err != nil {
		t.Fatal(err)
	}
	if _, err := first.GetObjectLibrary(f.ctx, readRequest); !errors.Is(err, controller.ErrOutcomeUnknown) {
		t.Fatalf("missing history became empty objects: %v", err)
	}
	if row, err := second.GetObjectLibrary(f.ctx, controller.ObjectLibraryReadRequest{TenantID: tenantB, LibraryID: libraryB, ActorID: "owner-b"}); err != nil || row.Revision != 1 {
		t.Fatalf("other tenant was affected by damaged scope: %v", err)
	}
	otherRead := controller.ObjectLibraryReadRequest{TenantID: tenantB, LibraryID: libraryB, ActorID: "owner-b"}
	otherCurrent, err := second.GetObjectLibrary(f.ctx, otherRead)
	if err != nil {
		t.Fatal(err)
	}
	otherRef := groupRef
	otherRef.TenantID, otherRef.LibraryID, otherRef.Digest = tenantB, libraryB, otherCurrent.Digest
	otherPolicy := domain.PolicyPackageCreate{TenantID: tenantB, Name: "Equipment services", OperationID: "equipment-policy"}
	otherDraft, err := f.store.ReservePolicyPackageDraft(f.ctx, "owner-b", pins, otherPolicy, candidate(otherRef))
	if err != nil {
		t.Fatal(err)
	}
	refs, err := secondStore.LookupObjectLibraryReferences(f.ctx, queryB)
	if err != nil || len(refs.Devices) != 0 || len(refs.Policies) != 1 || refs.Policies[0] != (domain.ObjectLibraryPolicyReference{
		ResourceID: otherDraft.ResourceID, Name: otherPolicy.Name, DraftRevision: otherDraft.Revision,
	}) {
		t.Fatalf("draft references for this library: %+v %v", refs, err)
	}
	archive := domain.ObjectLibraryArchive{ObjectLibraryScope: rename.ObjectLibraryScope, ExpectedRevision: 2, OperationID: "archive-equipment"}
	if _, err := f.store.ArchiveObjectLibrary(f.ctx, "owner-b", pins, archive); !errors.Is(err, domain.ErrObjectLibraryInUse) {
		t.Fatalf("library with an active draft reference was archived: %v", err)
	}
	if _, err := f.store.UpdatePolicyPackageDraft(f.ctx, "owner-b", pins, domain.PolicyPackageUpdate{TenantID: tenantB,
		ResourceID: otherDraft.ResourceID, ExpectedRevision: otherDraft.Revision, Archive: true}, controller.CurrentIntentRecord{}); err != nil {
		t.Fatal(err)
	}
	if refs, err := secondStore.LookupObjectLibraryReferences(f.ctx, queryB); err != nil || len(refs.Policies) != 0 || len(refs.Devices) != 0 {
		t.Fatalf("archived draft remained a live reference: %+v %v", refs, err)
	}
	archived, err := f.store.ArchiveObjectLibrary(f.ctx, "owner-b", pins, archive)
	if err != nil || !archived.Archived || archived.Name != rename.Name || archived.Revision != 3 {
		t.Fatalf("archive library: %+v %v", archived, err)
	}
	if replay, err := secondStore.ArchiveObjectLibrary(f.ctx, "owner-b", pins, archive); err != nil || replay != archived {
		t.Fatalf("exact archive replay: %+v %v", replay, err)
	}
	otherPolicy.OperationID = "after-archive"
	if _, err := f.store.ReservePolicyPackageDraft(f.ctx, "owner-b", pins, otherPolicy, candidate(otherRef)); !errors.Is(err, domain.ErrObjectLibraryArchived) {
		t.Fatalf("new draft referenced an archived library: %v", err)
	}
	otherPreview.CreateIfAbsent, otherPreview.ExpectedRevision = false, 1
	if _, err := second.PreviewObjectLibrary(f.ctx, otherPreview); !errors.Is(err, domain.ErrObjectLibraryArchived) {
		t.Fatalf("archived object library remained writable: %v", err)
	}
	if row, err := second.GetObjectLibrary(f.ctx, otherRead); err != nil || row.Digest != otherCurrent.Digest {
		t.Fatalf("archived library lost persisted configuration: %+v %v", row, err)
	}
	t.Log("real dual-etcd authority: scoped immutable source generations, typed configuration preview/commit/read, linked Work, independent tenants, source freshness, CAS, historical replay, revocation and missing history; configuration never produced a native installation")
}
