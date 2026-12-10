package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/adapters/rulesource"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/rulesourcerefresh"
)

const propagationActor = "control-plane-refresh"

// propagationFixture assembles the ordinary commit and preview controllers over
// the real etcd authority, so a refresh runs the same preview/commit path an
// operator edit uses.
type propagationFixture struct {
	f       inventoryAuthorityFixture
	auth    *authorizer.Authorizer
	commits *controller.CommitService
	preview *controller.PreviewIntentService
	tenant  string
	library string
	source  string
	policy  string
	pinned  string
}

func newPropagationFixture(t *testing.T) *propagationFixture {
	t.Helper()
	f := newInventoryAuthorityFixture(t)
	p := &propagationFixture{f: f, tenant: f.scope.TenantID, library: "chnroutes-library", source: "chnroutes"}
	p.policy = domain.PolicyPackageID(p.tenant, propagationActor, "chnroutes-policy")
	p.pinned = domain.PolicyPackageID(p.tenant, propagationActor, "pinned-policy")
	p.grant(t, 1)
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	p.auth = auth
	commits, err := controller.NewCommitService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	p.commits = commits
	currentIntent, err := controller.NewCurrentIntentService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := controller.NewPublishingPreviewIntentService(currentIntent, commits)
	if err != nil {
		t.Fatal(err)
	}
	p.preview = preview
	return p
}

func (p *propagationFixture) encode(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// grant publishes commit and read grants for the service actor on the library
// and both packages, exactly as an operator's role would.
func (p *propagationFixture) grant(t *testing.T, generation uint64) {
	t.Helper()
	p.grantResources(t, generation, domain.ObjectLibraryResourceID(p.tenant, p.library), p.policy, p.pinned)
}

// grantResources republishes the actor's grants over exactly these resources,
// so a test can simulate an operator who may change the library but not a
// policy package.
func (p *propagationFixture) grantResources(t *testing.T, generation uint64, resources ...string) {
	t.Helper()
	commit := commitpolicy.Snapshot{Schema: commitpolicy.SnapshotSchema, Tenant: p.tenant, Version: time.Now().UTC().Format(time.RFC3339Nano), Complete: true}
	read := policy.Snapshot{Tenant: p.tenant, Version: commit.Version, Complete: true}
	for _, resource := range resources {
		commit.Grants = append(commit.Grants, commitpolicy.Grant{Actor: propagationActor, Resource: resource, Operation: controller.CommitIntentOperation})
		for _, operation := range []string{controller.IntentReadOperation, controller.WorkReadOperation, controller.WorkArtifactReadOperation} {
			read.Grants = append(read.Grants, policy.Grant{Actor: propagationActor, Resource: resource, Operation: operation})
		}
	}
	descriptor, err := authorizer.DescribeSnapshot(generation, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	fence := domain.AuthFence{TenantID: p.tenant, AuthorityEpoch: p.f.head.Epoch, Generation: generation, Phase: domain.AuthFenceActive, Snapshot: descriptor}
	keys := keysFor(p.f.root, controller.AtomicCommit{TenantID: p.tenant}, 0, "")
	prefix := p.f.root + "/tenants/" + component(p.tenant) + "/auth/snapshots/"
	if _, err := p.f.primary.Txn(p.f.ctx).Then(clientv3.OpPut(keys.fence, string(p.encode(t, fence))), clientv3.OpPut(keys.epoch, p.f.head.Epoch),
		clientv3.OpPut(prefix+"commit-intent", string(p.encode(t, commit))), clientv3.OpPut(prefix+"inventory-read", string(p.encode(t, read)))).Commit(); err != nil {
		t.Fatal(err)
	}
}

func (p *propagationFixture) fence(t *testing.T, resource string) domain.AuthFencePreconditions {
	t.Helper()
	grant, err := p.auth.AuthorizeCommit(p.f.ctx, propagationActor, p.tenant, resource)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := controller.AuthorizeFenceUse(grant.Fence, grant.Epoch, domain.AuthUseRequest{TenantID: p.tenant,
		ResourceID: resource, ActorID: propagationActor, Operation: controller.CommitIntentOperation}, grant.Decision)
	if err != nil {
		t.Fatal(err)
	}
	return fence
}

func (p *propagationFixture) seedSources(t *testing.T, body string) domain.IPRuleSourceVersion {
	t.Helper()
	source, err := compiler.NormalizeIPRuleSource(p.tenant, domain.IPRuleSourceVersion{SourceID: p.source, GroupID: "chnroutes-group",
		Format: compiler.IPRuleSourceFormat, UpstreamVersion: "seed-0001", UpstreamDigest: digestBytes([]byte(body)), ImportedAt: "2026-12-01T00:00:00Z"}, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	registration := domain.ObjectLibrarySourcesRegistration{SchemaVersion: domain.ObjectLibrarySourcesVersion, TenantID: p.tenant, LibraryID: p.library,
		Generation: 1, Sources: domain.IPRuleSourceSnapshot{SchemaVersion: compiler.IPRuleSourcesCompileSchema, TenantID: p.tenant, Sources: []domain.IPRuleSourceVersion{source}}}
	if err := p.f.store.RegisterObjectLibrarySources(p.f.ctx, p.encode(t, registration)); err != nil {
		t.Fatal(err)
	}
	return source
}

func (p *propagationFixture) publishLibrary(t *testing.T, seed domain.IPRuleSourceVersion) (uint64, string) {
	t.Helper()
	resource := domain.ObjectLibraryResourceID(p.tenant, p.library)
	library := domain.ObjectLibraryIntent{SchemaVersion: domain.ObjectLibraryIntentVersion, TenantID: p.tenant, LibraryID: p.library,
		AddressGroups: []domain.LibraryAddressGroup{},
		RuleSources:   []domain.LibraryRuleSource{{SourceID: seed.SourceID, GroupID: seed.GroupID, UpstreamVersion: seed.UpstreamVersion, UpstreamDigest: seed.UpstreamDigest}}}
	canonical, err := library.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	raw := p.encode(t, canonical)
	preview, err := p.commits.PreviewObjectLibrary(p.f.ctx, controller.PreviewIntentRequest{TenantID: p.tenant, ResourceID: resource,
		ActorID: propagationActor, CreateIfAbsent: true, Candidate: raw})
	if err != nil {
		t.Fatalf("library preview: %v", err)
	}
	result, err := p.commits.SubmitObjectLibrary(p.f.ctx, controller.CommitRequest{TenantID: p.tenant, ResourceID: resource, ActorID: propagationActor,
		RequestID: "library-create", IdempotencyKey: "library-create", Precondition: controller.CreateIfAbsent, Content: raw, PlanHash: preview.PlanHash})
	if err != nil || result.Revision != 1 {
		t.Fatalf("library publication: %+v %v", result, err)
	}
	return result.Revision, digestBytes(raw)
}

// policyDraft mirrors the library's rule-source group with its exact frozen
// prefixes, as the local import helper emits a candidate intent. A refresh
// must replace those mirrored prefixes together with the library pin.
func (p *propagationFixture) policyDraft(t *testing.T, seed domain.IPRuleSourceVersion) []byte {
	t.Helper()
	members := make([]any, 0, len(seed.Prefixes))
	for _, prefix := range seed.Prefixes {
		members = append(members, map[string]any{"id": "prefix:" + prefix.String(), "prefix": prefix.String()})
	}
	return p.encode(t, map[string]any{
		"schemaVersion": compiler.IntentSnapshotSchemaVersion, "tenantId": p.tenant,
		"defaultAction": map[string]string{"kind": "block"},
		"addressGroups": []any{map[string]any{"tenantId": p.tenant, "id": seed.GroupID, "members": members}},
		"rules": []any{map[string]any{"id": "chnroutes", "order": 1,
			"match":  map[string]any{"sourceGroups": []any{map[string]string{"tenantId": p.tenant, "groupId": seed.GroupID}}},
			"action": map[string]string{"kind": "block"}}},
	})
}

func (p *propagationFixture) reservePolicy(t *testing.T, resource, operation string, draft []byte) {
	t.Helper()
	create := domain.PolicyPackageCreate{TenantID: p.tenant, OperationID: operation, Name: operation}
	if _, err := p.f.store.ReservePolicyPackageDraft(p.f.ctx, propagationActor, p.fence(t, resource), create, draft); err != nil {
		t.Fatal(err)
	}
}

func (p *propagationFixture) declare(t *testing.T, resource string, follow *string) {
	t.Helper()
	if _, err := p.f.store.UpdatePolicyPackageDraft(p.f.ctx, propagationActor, p.fence(t, resource), domain.PolicyPackageUpdate{TenantID: p.tenant,
		ResourceID: resource, ExpectedRevision: 1, FollowObjectLibrary: follow}, controller.CurrentIntentRecord{}); err != nil {
		t.Fatal(err)
	}
}

func (p *propagationFixture) sourceVersion(t *testing.T, body, version string) domain.IPRuleSourceVersion {
	t.Helper()
	source, err := compiler.NormalizeIPRuleSource(p.tenant, domain.IPRuleSourceVersion{SourceID: p.source, GroupID: "chnroutes-group",
		Format: compiler.IPRuleSourceFormat, UpstreamVersion: version, UpstreamDigest: digestBytes([]byte(body)), ImportedAt: "2026-12-10T00:00:00Z"}, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestPropagationAdvancesLibraryAndFollowingPolicyThroughCommitPath(t *testing.T) {
	p := newPropagationFixture(t)
	seed := p.seedSources(t, "1.0.1.0/24\n1.0.2.0/23\n")
	if revision, _ := p.publishLibrary(t, seed); revision != 1 {
		t.Fatalf("seed library revision: %d", revision)
	}
	library, revision, _, err := p.f.store.CurrentObjectLibrary(p.f.ctx, p.tenant, p.library)
	if err != nil || revision != 1 || library.LibraryID != p.library {
		t.Fatalf("library read: %+v %d %v", library, revision, err)
	}
	draft := p.policyDraft(t, seed)
	p.reservePolicy(t, p.policy, "chnroutes-policy", draft)
	p.declare(t, p.policy, &p.library)
	// A second package mentions the library but does not declare following.
	p.reservePolicy(t, p.pinned, "pinned-policy", draft)

	service, err := rulesourcerefresh.New(p.f.store, &scriptedPropagationFetcher{body: []byte("1.0.1.0/24\n1.0.16.0/20\n")})
	if err != nil {
		t.Fatal(err)
	}
	service, err = service.WithPropagation(p.f.store, rulesourcerefresh.CommitPublisher{Previewer: p.preview, Commits: p.commits}, propagationActor)
	if err != nil {
		t.Fatal(err)
	}
	record, err := service.Refresh(p.f.ctx, rulesourcerefresh.Target{TenantID: p.tenant, LibraryID: p.library, SourceID: p.source,
		URL: "https://example.com/chnroutes.txt", Interval: time.Minute, Mode: domain.RuleSourceRefreshAuto, DropPercent: 50})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if record.LastAttempt == nil || record.LastAttempt.Outcome != domain.RuleSourceRefreshPublished {
		t.Fatalf("attempt: %+v", record.LastAttempt)
	}
	if record.Propagation == nil || record.Propagation.LibraryRevision != 2 || len(record.Propagation.Policies) != 1 ||
		record.Propagation.Policies[0].ResourceID != p.policy || record.Propagation.Policies[0].Revision != 1 {
		t.Fatalf("propagation: %+v", record.Propagation)
	}
	advanced, advancedRevision, _, err := p.f.store.CurrentObjectLibrary(p.f.ctx, p.tenant, p.library)
	if err != nil || advancedRevision != 2 || advanced.RuleSources[0].UpstreamDigest != record.LastAttempt.Sha256 {
		t.Fatalf("advanced library: %+v %d %v", advanced.RuleSources, advancedRevision, err)
	}
	// The operator's saved draft is a working copy and is never rewritten; the
	// follow promise re-pins the published revision instead.
	readDraft := func(resource string) []byte {
		t.Helper()
		record, found, err := p.f.store.LookupPolicyPackage(p.f.ctx, controller.AtomicIntentRead{TenantID: p.tenant, ResourceID: resource, AuthorizationFence: p.fence(t, resource)})
		if err != nil || !found || record.Draft == nil {
			t.Fatalf("policy read %s: %+v %v", resource, record, err)
		}
		return record.Draft
	}
	if string(readDraft(p.policy)) != string(draft) || string(readDraft(p.pinned)) != string(draft) {
		t.Fatal("a saved draft was rewritten by the refresh")
	}
	following, err := p.f.store.ListFollowingPolicies(p.f.ctx, p.tenant, p.library)
	if err != nil || len(following) != 1 || following[0].ResourceID != p.policy || following[0].PublishedRevision != 1 {
		t.Fatalf("following policies: %+v %v", following, err)
	}
	followed := following[0].Draft
	if string(followed) == string(draft) {
		t.Fatal("the following package was not re-pinned")
	}
	var followedDoc struct {
		AddressGroups []struct {
			ID      string `json:"id"`
			Members []struct {
				Prefix string `json:"prefix"`
			} `json:"members"`
		} `json:"addressGroups"`
	}
	if json.Unmarshal(followed, &followedDoc) != nil || len(followedDoc.AddressGroups) != 1 {
		t.Fatalf("following package was not valid policy JSON: %s", followed)
	}
	if got := len(followedDoc.AddressGroups[0].Members); got != 2 || followedDoc.AddressGroups[0].Members[1].Prefix != "1.0.16.0/20" {
		t.Fatalf("mirrored group was not refreshed: %s", followed)
	}
	if _, err := compiler.AnalyzeIntentSnapshot(p.tenant, domain.Snapshot{Kind: domain.SnapshotIntent, Version: "followed",
		Digest: digestBytes(followed), Content: followed}); err != nil {
		t.Fatalf("following package no longer compiles: %v", err)
	}
}

// scriptedPropagationFetcher returns one fixed body without network access.
type scriptedPropagationFetcher struct{ body []byte }

func (f *scriptedPropagationFetcher) FetchIP(_ context.Context, _ string, spec rulesource.IPImport) (domain.IPRuleSourceVersion, error) {
	return spec.Decode(bytes.NewReader(f.body))
}

// propagationService assembles the refresh service over the fixture.
func (p *propagationFixture) propagationService(t *testing.T, body string) *rulesourcerefresh.Service {
	t.Helper()
	service, err := rulesourcerefresh.New(p.f.store, &scriptedPropagationFetcher{body: []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	service, err = service.WithPropagation(p.f.store, rulesourcerefresh.CommitPublisher{Previewer: p.preview, Commits: p.commits}, propagationActor)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func (p *propagationFixture) autoTarget() rulesourcerefresh.Target {
	return rulesourcerefresh.Target{TenantID: p.tenant, LibraryID: p.library, SourceID: p.source,
		URL: "https://example.com/chnroutes.txt", Interval: time.Minute, Mode: domain.RuleSourceRefreshAuto, DropPercent: 50}
}

func TestPropagationManualModeWaitsForConfirm(t *testing.T) {
	p := newPropagationFixture(t)
	seed := p.seedSources(t, "1.0.1.0/24\n1.0.2.0/23\n")
	p.publishLibrary(t, seed)
	draft := p.policyDraft(t, seed)
	p.reservePolicy(t, p.policy, "chnroutes-policy", draft)
	p.declare(t, p.policy, &p.library)
	service := p.propagationService(t, "1.0.1.0/24\n1.0.16.0/20\n")
	target := p.autoTarget()
	target.Mode = domain.RuleSourceRefreshManual
	record, err := service.Refresh(p.f.ctx, target)
	if err != nil {
		t.Fatalf("manual refresh: %v", err)
	}
	if record.LastAttempt == nil || record.LastAttempt.Outcome != domain.RuleSourceRefreshPending || record.Candidate == nil {
		t.Fatalf("manual attempt: %+v", record.LastAttempt)
	}
	// Nothing advanced before the operator reviewed the diff.
	if _, revision, _, err := p.f.store.CurrentObjectLibrary(p.f.ctx, p.tenant, p.library); err != nil || revision != 1 {
		t.Fatalf("library advanced before confirm: %d %v", revision, err)
	}
	if following, err := p.f.store.ListFollowingPolicies(p.f.ctx, p.tenant, p.library); err != nil || len(following) != 1 || following[0].PublishedRevision != 0 {
		t.Fatalf("policy published before confirm: %+v %v", following, err)
	}
	if _, err := service.Confirm(p.f.ctx, target.Scope(), record.Candidate.Source.UpstreamDigest); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	record, _, err = p.f.store.LookupRuleSourceRefresh(p.f.ctx, target.Scope())
	if err != nil || record.LastAttempt.Outcome != domain.RuleSourceRefreshPublished || record.Propagation == nil {
		t.Fatalf("confirmed attempt: %+v %v", record.LastAttempt, err)
	}
	if record.Propagation.LibraryRevision != 2 || len(record.Propagation.Policies) != 1 {
		t.Fatalf("confirmed propagation: %+v", record.Propagation)
	}
	following, err := p.f.store.ListFollowingPolicies(p.f.ctx, p.tenant, p.library)
	if err != nil || len(following) != 1 || following[0].PublishedRevision != 1 {
		t.Fatalf("following after confirm: %+v %v", following, err)
	}
}

func TestPropagationStopsAtThePolicyLegAndResumes(t *testing.T) {
	p := newPropagationFixture(t)
	seed := p.seedSources(t, "1.0.1.0/24\n1.0.2.0/23\n")
	p.publishLibrary(t, seed)
	draft := p.policyDraft(t, seed)
	p.reservePolicy(t, p.policy, "chnroutes-policy", draft)
	p.declare(t, p.policy, &p.library)
	// The actor may advance the library but is not allowed to change the
	// policy package: the chain must stop before the policy publishes.
	p.grantResources(t, 2, domain.ObjectLibraryResourceID(p.tenant, p.library))
	service := p.propagationService(t, "1.0.1.0/24\n1.0.16.0/20\n")
	record, err := service.Refresh(p.f.ctx, p.autoTarget())
	if err == nil {
		t.Fatal("refresh succeeded without a policy grant")
	}
	if record.LastAttempt == nil || record.LastAttempt.Outcome != domain.RuleSourceRefreshRejected ||
		record.LastAttempt.Fault != domain.RuleSourceFaultPropagation {
		t.Fatalf("attempt: %+v", record.LastAttempt)
	}
	// The library advanced and is reported; no policy changed, so the data
	// plane kept its previous intent.
	if record.Propagation == nil || record.Propagation.LibraryRevision != 2 || len(record.Propagation.Policies) != 0 {
		t.Fatalf("propagation prefix: %+v", record.Propagation)
	}
	library, revision, _, readErr := p.f.store.CurrentObjectLibrary(p.f.ctx, p.tenant, p.library)
	if readErr != nil || revision != 2 || digestBytes([]byte(library.RuleSources[0].UpstreamVersion)) == "" {
		t.Fatalf("library: %d %+v %v", revision, library.RuleSources, readErr)
	}
	if following, err := p.f.store.ListFollowingPolicies(p.f.ctx, p.tenant, p.library); err != nil || len(following) != 1 || following[0].PublishedRevision != 0 {
		t.Fatalf("policy changed despite failure: %+v %v", following, err)
	}
	// Restoring the grant and refreshing again resumes at the policy leg
	// instead of creating a second library revision.
	p.grant(t, 3)
	record, err = service.Refresh(p.f.ctx, p.autoTarget())
	if err != nil {
		t.Fatalf("resumed refresh: %v", err)
	}
	if record.LastAttempt.Outcome != domain.RuleSourceRefreshPublished || record.Propagation.LibraryRevision != 2 ||
		len(record.Propagation.Policies) != 1 {
		t.Fatalf("resumed propagation: %+v %+v", record.LastAttempt, record.Propagation)
	}
	if _, revision, _, err := p.f.store.CurrentObjectLibrary(p.f.ctx, p.tenant, p.library); err != nil || revision != 2 {
		t.Fatalf("library advanced twice: %d %v", revision, err)
	}
	following, err := p.f.store.ListFollowingPolicies(p.f.ctx, p.tenant, p.library)
	if err != nil || len(following) != 1 || following[0].PublishedRevision != 1 {
		t.Fatalf("following after resume: %+v %v", following, err)
	}
}

func TestPropagationRollsBackBySubmittingThePreviousRevisions(t *testing.T) {
	p := newPropagationFixture(t)
	seed := p.seedSources(t, "1.0.1.0/24\n1.0.2.0/23\n")
	p.publishLibrary(t, seed)
	draft := p.policyDraft(t, seed)
	p.reservePolicy(t, p.policy, "chnroutes-policy", draft)
	p.declare(t, p.policy, &p.library)
	before, beforeRevision, beforeDigest, err := p.f.store.CurrentObjectLibrary(p.f.ctx, p.tenant, p.library)
	if err != nil || beforeRevision != 1 {
		t.Fatal(err)
	}
	service := p.propagationService(t, "1.0.1.0/24\n1.0.16.0/20\n")
	record, err := service.Refresh(p.f.ctx, p.autoTarget())
	if err != nil || record.Propagation == nil || record.Propagation.LibraryRevision != 2 {
		t.Fatalf("refresh: %+v %v", record.Propagation, err)
	}
	following, err := p.f.store.ListFollowingPolicies(p.f.ctx, p.tenant, p.library)
	if err != nil || following[0].PublishedRevision != 1 {
		t.Fatalf("following: %+v %v", following, err)
	}
	// Rollback is the ordinary edit path: restore the exact compile input the
	// previous library revision pinned, then publish the previous content as a
	// new revision. Both the library and the policy package keep their old bytes.
	registration, err := p.f.store.RuleSourceRegistration(p.f.ctx, p.tenant, p.library)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.f.store.PublishRuleSourceVersion(p.f.ctx, p.tenant, p.library, seed, registration.Generation); err != nil {
		t.Fatalf("restore source version: %v", err)
	}
	libraryResource := domain.ObjectLibraryResourceID(p.tenant, p.library)
	raw, err := compiler.CanonicalObjectLibrary(before)
	if err != nil {
		t.Fatal(err)
	}
	rollbackPreview, err := p.commits.PreviewObjectLibrary(p.f.ctx, controller.PreviewIntentRequest{TenantID: p.tenant,
		ResourceID: libraryResource, ActorID: propagationActor, ExpectedRevision: record.Propagation.LibraryRevision, Candidate: raw})
	if err != nil {
		t.Fatalf("rollback preview: %v", err)
	}
	if _, err := p.commits.SubmitObjectLibrary(p.f.ctx, controller.CommitRequest{TenantID: p.tenant, ResourceID: libraryResource,
		ActorID: propagationActor, RequestID: "rollback-library", IdempotencyKey: "rollback-library", Precondition: controller.UpdateRevision,
		ExpectedRevision: record.Propagation.LibraryRevision, PlanHash: rollbackPreview.PlanHash, Content: raw}); err != nil {
		t.Fatalf("rollback library: %v", err)
	}
	restored, restoredRevision, restoredDigest, err := p.f.store.CurrentObjectLibrary(p.f.ctx, p.tenant, p.library)
	if err != nil || restoredRevision != 3 || restoredDigest != beforeDigest || restored.RuleSources[0].UpstreamDigest != seed.UpstreamDigest {
		t.Fatalf("restored library: %d %s %+v %v", restoredRevision, restoredDigest, restored.RuleSources, err)
	}
	policyPreview, err := p.preview.Preview(p.f.ctx, controller.PreviewIntentRequest{TenantID: p.tenant, ResourceID: p.policy,
		ActorID: propagationActor, ExpectedRevision: following[0].PublishedRevision, Candidate: draft})
	if err != nil {
		t.Fatalf("policy rollback preview: %v", err)
	}
	if _, err := p.commits.Submit(p.f.ctx, controller.CommitRequest{TenantID: p.tenant, ResourceID: p.policy, ActorID: propagationActor,
		RequestID: "rollback-policy", IdempotencyKey: "rollback-policy", Precondition: controller.UpdateRevision,
		ExpectedRevision: following[0].PublishedRevision, PlanHash: policyPreview.PlanHash, Content: draft}); err != nil {
		t.Fatalf("rollback policy: %v", err)
	}
	rolledBack, err := p.f.store.ListFollowingPolicies(p.f.ctx, p.tenant, p.library)
	if err != nil || rolledBack[0].PublishedRevision != 2 || string(rolledBack[0].Draft) != string(draft) {
		t.Fatalf("rolled back policy: %+v %v", rolledBack, err)
	}
}
