package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	kerrors "github.com/go-kratos/kratos/v2/errors"
	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/dnsrulesource"
	"switchyard/internal/service/policypackage"
)

type dnsDraftTestGrants struct{}

func (dnsDraftTestGrants) Resume(context.Context, string, domain.PolicyPackageCreate) (bool, error) {
	return false, errors.New("not an authorized create operation in this test")
}
func (dnsDraftTestGrants) Publish(context.Context, string, domain.PolicyPackageCreate, controller.CommitAuthorization) error {
	return errors.New("not an authorized publish operation in this test")
}

func TestDNSDomainGroupReferencesBridgeSourceVersionsAndPolicyDraft(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	const owner = "ory:v1:dns-owner"
	const policyEditor = "ory:v1:policy-editor"
	scope := domain.DNSRuleSourceScope{TenantID: f.scope.TenantID, LibraryID: "office-domains"}
	create := domain.PolicyPackageCreate{TenantID: scope.TenantID, OperationID: "create-policy-draft", Name: "办公室策略"}
	resource := domain.PolicyPackageID(scope.TenantID, owner, create.OperationID)
	access, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	dnsGroupTestGrants(t, f, scope, resource, owner, policyEditor)
	grant, err := access.AuthorizeCommit(f.ctx, owner, scope.TenantID, scope.ResourceID())
	if err != nil {
		t.Fatal(err)
	}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch,
		domain.AuthUseRequest{TenantID: scope.TenantID, ResourceID: scope.ResourceID(), ActorID: owner, Operation: controller.CommitIntentOperation}, grant.Decision)
	if err != nil {
		t.Fatal(err)
	}
	stageSource := func(base uint64, version, raw string) domain.DNSDomainGroupSourceRef {
		t.Helper()
		pin := domain.DNSDomainSourcePin{SourceID: "feed", Format: compiler.DNSDomainListFormat, UpstreamVersion: version, UpstreamDigest: digestBytes([]byte(raw))}
		entry, err := compiler.NormalizeDNSDomainSource(scope.TenantID, pin, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		token := digestBytes([]byte(version))
		pending := domain.DNSRuleSourcePending{Scope: scope, Actor: owner, AuthorizationFence: fence, BaseGeneration: base,
			Token: token, ExpiresAt: now.Add(compiler.DNSRuleSourcePreviewLifetime), Entry: domain.DNSRuleSourceEntry{DNSDomainSource: entry}}
		if _, err := f.store.StageDNSRuleSource(f.ctx, pending, fence, now); err != nil {
			t.Fatal(err)
		}
		saved, err := f.store.SaveDNSRuleSource(f.ctx, scope, owner, fence, base, token, now)
		if err != nil || saved.Generation != base+1 {
			t.Fatalf("save source: %+v %v", saved, err)
		}
		return domain.DNSDomainGroupSourceRef{SourceID: pin.SourceID, Generation: saved.Generation, Digest: pin.UpstreamDigest}
	}
	oldSource := stageSource(0, "v1", "suffix:old.example.test\n")
	_ = stageSource(1, "v2", "suffix:new.example.test\n")
	groupService, err := dnsrulesource.New(dnsRuleSourceBrowserIdentity{owner}, access, f.store, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	zero := uint64(0)
	input := &v1.SaveDnsDomainGroupRequest{TenantId: scope.TenantID, LibraryId: scope.LibraryID, Name: "日常站点", OperationId: "first", ExpectedRevision: &zero,
		Patterns: []*v1.DnsRuleSourcePattern{{Kind: "exact", Name: "App.Example.Test."}, {Kind: "suffix", Name: "skip.old.example.test", Excluded: true}},
		Sources:  []*v1.DnsDomainGroupSourceReference{{SourceId: oldSource.SourceID, Generation: oldSource.Generation, Sha256: oldSource.Digest}}}
	first, err := groupService.SaveDnsDomainGroup(f.ctx, input)
	if err != nil || first.GetSummary().GetIncluded() != 2 || first.GetSummary().GetExcluded() != 1 || first.Patterns[0].Name != "app.example.test" {
		t.Fatalf("group version from immutable rules: %s %v", first, err)
	}
	ref := first.Summary.Reference
	lookup, err := f.store.LookupDNSDomainGroup(f.ctx, scope, fence, ref.GroupId, &ref.Revision)
	if err != nil || lookup.Group.Include[1].Name != "old.example.test" {
		t.Fatalf("group moved to the latest source instead of its pin: %#v %v", lookup, err)
	}
	input.GroupId, input.ExpectedRevision, input.OperationId, input.Name = &ref.GroupId, &ref.Revision, "rename", "办公站点"
	updated, err := groupService.SaveDnsDomainGroup(f.ctx, input)
	if err != nil || updated.GetSummary().GetReference().GetRevision() != 2 {
		t.Fatalf("domain group update: %s %v", updated, err)
	}
	if retry, err := groupService.SaveDnsDomainGroup(f.ctx, input); err != nil || retry.GetSummary().GetReference().GetSha256() != updated.GetSummary().GetReference().GetSha256() {
		t.Fatalf("exact retry did not retain version: %s %v", retry, err)
	}
	catalog, err := groupService.GetDnsDomainGroups(f.ctx, &v1.GetDnsDomainGroupsRequest{TenantId: scope.TenantID, LibraryId: scope.LibraryID})
	if err != nil || len(catalog.Items) != 1 || catalog.Items[0].Name != "办公站点" || catalog.Items[0].Reference.Revision != 2 {
		t.Fatalf("current catalog: %s %v", catalog, err)
	}
	old, err := groupService.GetDnsDomainGroups(f.ctx, &v1.GetDnsDomainGroupsRequest{TenantId: scope.TenantID, LibraryId: scope.LibraryID, GroupId: &ref.GroupId, Revision: &ref.Revision})
	if err != nil || old.GetDetail().GetSummary().GetReference().GetSha256() != ref.Sha256 || old.Detail.Summary.Name != "日常站点" {
		t.Fatalf("historical domain group changed: %s %v", old, err)
	}

	name := "SKIP.OLD.EXAMPLE.TEST."
	runtimeRequest := &v1.GetDnsRuntimeRequest{TenantId: scope.TenantID, LibraryId: scope.LibraryID, GroupId: ref.GroupId, Revision: ref.Revision, Sha256: ref.Sha256,
		NodeId: f.scope.NodeID, NamespaceId: f.scope.NamespaceID, IngressPointId: f.scope.IngressPointID, SourceKey: f.source.NativeKey,
		SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, Name: &name}
	runtimeRequest.NodeId = "unassigned"
	if _, err := groupService.GetDnsRuntime(f.ctx, runtimeRequest); !kerrors.IsForbidden(err) {
		t.Fatalf("library authorization granted runtime from an unrelated node: %v", err)
	}
	resolverRequest := &v1.ListDnsResolversRequest{TenantId: scope.TenantID, NodeId: "unassigned", NamespaceId: f.scope.NamespaceID,
		IngressPointId: f.scope.IngressPointID, SourceKey: f.source.NativeKey, SourceKind: runtimeRequest.SourceKind}
	if _, err := groupService.ListDnsResolvers(f.ctx, resolverRequest); !kerrors.IsForbidden(err) {
		t.Fatalf("library authorization revealed resolvers from an unrelated node: %v", err)
	}
	resolverRequest.NodeId = f.scope.NodeID
	runtimeRequest.NodeId = f.scope.NodeID
	diagnostic, err := groupService.GetDnsRuntime(f.ctx, runtimeRequest)
	if err != nil || diagnostic.GetState() != "unavailable" || diagnostic.GetReason() != "no-runtime-observation" ||
		diagnostic.GetName() != "skip.old.example.test" || diagnostic.GetNameMatch() != "excluded" || len(diagnostic.GetAddressFamilies()) != 0 {
		t.Fatalf("missing native state altered the configured name result: %s %v", diagnostic, err)
	}
	now := time.Now().UTC()
	observation := f.observation(t, uuid.NewString(), "", 1, now).Observation
	observation.Snapshot.DNSRuntime = []domain.DNSRuntimeObservation{{
		Resolver: domain.DNSResolverScope{Node: f.scope.NodeRecoveryScope, IngressPointID: f.scope.IngressPointID, ResolverID: "configured-resolver", Generation: 1},
		Group:    lookup.Group.Version, Backend: domain.DNSRuntimeBackend(f.source.Kind), State: domain.DNSRuntimeUnavailable,
		ObservedAt: now, Reason: domain.DNSRuntimeBindingMissing,
	}}
	observation.SnapshotHash = hashInventorySnapshot(t, observation.Snapshot)
	if err := f.store.RecordInventoryObservation(f.ctx, f.scope.NodeRecoveryScope, f.sign(t, observation)); err != nil {
		t.Fatal(err)
	}
	diagnostic, err = groupService.GetDnsRuntime(f.ctx, runtimeRequest)
	if err != nil || diagnostic.GetState() != "unavailable" || diagnostic.GetReason() != domain.DNSRuntimeBindingMissing ||
		diagnostic.GetResolverId() != "configured-resolver" || len(diagnostic.GetAddressFamilies()) != 0 {
		t.Fatalf("signed native result did not preserve unavailable reason: %s %v", diagnostic, err)
	}
	resolvers, err := groupService.ListDnsResolvers(f.ctx, resolverRequest)
	if err != nil || resolvers.GetState() != "reported" || len(resolvers.GetItems()) != 1 ||
		resolvers.Items[0].GetResolverId() != "configured-resolver" || resolvers.Items[0].GetReason() != domain.DNSRuntimeBindingMissing {
		t.Fatalf("signed resolver catalogue did not preserve the exact scope and status: %s %v", resolvers, err)
	}

	seed := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`)
	created, err := f.store.ReservePolicyPackageDraft(f.ctx, owner, fence, create, seed)
	if err != nil {
		t.Fatal(err)
	}
	createService := func(actor string) *policypackage.Service {
		t.Helper()
		svc, err := policypackage.New(dnsRuleSourceBrowserIdentity{actor}, access, f.store, dnsDraftTestGrants{})
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	policyRef := lookup.Group.Version
	nativePublication := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource, ActorID: owner, AuthorizationFence: fence}
	_, dnsGuard, err := f.store.authorizedOpenWrtDNSGroup(f.ctx, nativePublication, policyRef)
	if err != nil || len(dnsGuard.KeyBytes()) == 0 {
		t.Fatalf("authorized native release could not pin historical DNS version: %v", err)
	}
	nativePublication.ActorID = policyEditor
	if _, _, err := f.store.authorizedOpenWrtDNSGroup(f.ctx, nativePublication, policyRef); !errors.Is(err, controller.ErrPlanRejected) {
		t.Fatalf("native release accepted unauthorized DNS version: %v", err)
	}
	makeDraft := func(group domain.DNSGroupVersion) []byte {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"schemaVersion": compiler.IntentSnapshotSchemaVersion, "tenantId": scope.TenantID,
			"defaultAction": map[string]string{"kind": "block"}, "addressGroups": []any{}, "rules": []any{map[string]any{
				"id": "domain-rule", "order": 1, "match": map[string]any{"destinationDomainGroups": []domain.DNSGroupVersion{group}}, "action": map[string]string{"kind": "block"},
			}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	draft := makeDraft(policyRef)
	update := &v1.UpdatePolicyPackageRequest{TenantId: scope.TenantID, ResourceId: resource, ExpectedRevision: &created.Revision, DraftJson: draft}
	if _, err := createService(policyEditor).UpdatePolicyPackage(f.ctx, update); !kerrors.IsForbidden(err) {
		t.Fatalf("policy editor could borrow a group from an unauthorized library: %v", err)
	}
	bad := policyRef
	bad.Digest = strings.Repeat("0", 64)
	nativePublication.ActorID = owner
	if _, _, err := f.store.authorizedOpenWrtDNSGroup(f.ctx, nativePublication, bad); !errors.Is(err, controller.ErrPlanRejected) {
		t.Fatalf("native release accepted forged DNS group digest: %v", err)
	}
	update.DraftJson = makeDraft(bad)
	if _, err := createService(owner).UpdatePolicyPackage(f.ctx, update); kerrors.Code(err) != 409 {
		t.Fatalf("draft accepted forged group digest: %v", err)
	}
	update.DraftJson = draft
	saved, err := createService(owner).UpdatePolicyPackage(f.ctx, update)
	if err != nil || saved.Revision != 2 || saved.PublishedRevision != 0 {
		t.Fatalf("policy draft did not retain valid pinned group: %s %v", saved, err)
	}
	analysis, err := compiler.AnalyzePolicyDraftSnapshot(scope.TenantID, domain.Snapshot{Kind: domain.SnapshotIntent, Version: "saved", Digest: saved.DraftSha256, Content: saved.DraftJson})
	if err != nil || len(analysis.DNSConditions) != 1 || analysis.DNSConditions[0].Groups[0] != policyRef {
		t.Fatalf("saved draft removed the domain group condition: %#v %v", analysis, err)
	}
	for _, backend := range []string{"linux", "openwrt-netifd", "opnsense-configd"} {
		var diagnostic compiler.CompileDiagnostic
		if err := compiler.ValidateDNSPolicyTarget(analysis, backend, "router"); !errors.As(err, &diagnostic) || diagnostic.Code != "unsupported-capability" || diagnostic.NodeID != "router" {
			t.Fatalf("target dropped unsupported DNS rules: %s %v", backend, err)
		}
	}
	if _, err := compiler.AnalyzeIntentSnapshot(scope.TenantID, domain.Snapshot{Kind: domain.SnapshotIntent, Version: "candidate", Digest: saved.DraftSha256, Content: saved.DraftJson}); err == nil {
		t.Fatal("native legacy analyzer silently dropped DNS conditions")
	}
	before := domain.Snapshot{Kind: domain.SnapshotIntent, Version: "before", Digest: digestBytes(seed), Content: seed}
	after := domain.Snapshot{Kind: domain.SnapshotIntent, Version: "candidate", Digest: saved.DraftSha256, Content: saved.DraftJson}
	if _, err := compiler.DiffResolvedIntent(scope.TenantID, before, after); !compiler.IsDNSPolicyCapabilityRejection(err) {
		t.Fatalf("ordinary preview treated DNS constraints as absent or a generic schema error: %v", err)
	}
}

func dnsGroupTestGrants(t *testing.T, f inventoryAuthorityFixture, scope domain.DNSRuleSourceScope, resource, owner, editor string) {
	t.Helper()
	commit := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: scope.TenantID, Version: "dns-groups-test", Complete: true,
		Grants: []commitpolicy.Grant{{Actor: owner, Resource: scope.ResourceID(), Operation: controller.CommitIntentOperation},
			{Actor: owner, Resource: resource, Operation: controller.CommitIntentOperation}, {Actor: editor, Resource: resource, Operation: controller.CommitIntentOperation}}}
	read := policy.Snapshot{Tenant: scope.TenantID, Version: commit.Version, Complete: true,
		Grants: []policy.Grant{{Actor: owner, Resource: scope.ResourceID(), Operation: controller.IntentReadOperation},
			{Actor: owner, Resource: f.scope.NodeID, Operation: domain.AuthOperationInventoryObservationRead},
			{Actor: owner, Resource: resource, Operation: controller.IntentReadOperation}, {Actor: editor, Resource: resource, Operation: controller.IntentReadOperation}}}
	descriptor, err := authorizer.DescribeSnapshot(1, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	fence := domain.AuthFence{TenantID: scope.TenantID, AuthorityEpoch: f.head.Epoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: scope.TenantID}, 0, "")
	prefix := f.root + "/tenants/" + component(scope.TenantID) + "/auth/snapshots/"
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, encode(fence)), clientv3.OpPut(keys.epoch, f.head.Epoch),
		clientv3.OpPut(prefix+"commit-intent", encode(commit)), clientv3.OpPut(prefix+"inventory-read", encode(read))).Commit(); err != nil {
		t.Fatal(err)
	}
}
