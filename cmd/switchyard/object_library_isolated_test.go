//go:build switchyard_isolated_test

package main

import (
	"context"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const objectLibraryServeMode = "serve-object-library"
const objectLibraryFirstGRPC = "127.0.0.1:8565"
const objectLibrarySecondGRPC = "127.0.0.1:8566"

func serveTestObjectLibraries(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, first, second *http.Client, serverPEM []byte, machines serveTestMachineCertificates, initial map[string]grantadmin.Change, actor string) {
	t.Helper()
	const libraryA, libraryB = "集合-α", "another/set-β"
	libraries := map[string]string{"tenant-a": libraryA, "tenant-b": libraryB}
	resources := map[string]string{}
	machine := "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0])
	changes := map[string]grantadmin.Change{}
	for _, tenant := range []string{"tenant-a", "tenant-b"} {
		resource := domain.ObjectLibraryResourceID(tenant, libraries[tenant])
		resources[tenant] = resource
		change := initial[tenant]
		change.OperationID, change.ExpectedRevision = "objects-grants", 1
		principals := []string{actor}
		if tenant == "tenant-a" {
			principals = append(principals, machine)
		}
		for _, principal := range principals {
			if catalogConsoleFixture() {
				for _, operation := range []string{controller.WorkListOperation, domain.AuthOperationAuditList, domain.AuthOperationAuditGet} {
					change.Read = append(change.Read, policy.Grant{Actor: principal, Resource: resource, Operation: operation})
				}
			}
			change.Commit = append(change.Commit, commitpolicy.Grant{Actor: principal, Resource: resource, Operation: controller.CommitIntentOperation})
			for _, operation := range []string{controller.IntentReadOperation, controller.WorkReadOperation, controller.WorkArtifactReadOperation} {
				change.Read = append(change.Read, policy.Grant{Actor: principal, Resource: resource, Operation: operation})
			}
		}
		runServeTestAuthorize(t, ctx, dir, operator, change, 2)
		changes[tenant] = change
	}
	call := func(client *http.Client, path string, message proto.Message, target proto.Message, want int) []byte {
		t.Helper()
		raw, err := protojson.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		code, body := serveTestRequest(t, ctx, client, http.MethodPost, path, raw, true)
		if code != want {
			t.Fatalf("%s HTTP %d want %d: %s", path, code, want, body)
		}
		if code == 200 && target != nil && protojson.Unmarshal(body, target) != nil {
			t.Fatalf("invalid object response %s", body)
		}
		return body
	}
	get := func(client *http.Client, tenant, library string, want int) *v1.GetObjectLibraryResponse {
		t.Helper()
		query := url.Values{"tenantId": {tenant}, "libraryId": {library}}
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/object-library?"+query.Encode(), nil, false)
		if code != want {
			t.Fatalf("object get HTTP %d want %d: %s", code, want, body)
		}
		if code != 200 {
			return nil
		}
		var result v1.GetObjectLibraryResponse
		if protojson.Unmarshal(body, &result) != nil {
			t.Fatal("invalid object get")
		}
		return &result
	}
	get(first, "tenant-a", libraryA, 404)
	provisioner := filepath.Join(dir, "object-source-operator.json")
	writeServeTestJSON(t, provisioner, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	register := func(registration domain.ObjectLibrarySourcesRegistration) {
		t.Helper()
		path := filepath.Join(dir, "object-sources.json")
		writeServeTestJSON(t, path, registration)
		if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "register-object-library-sources", "--config", provisioner, "--sources", path).CombinedOutput(); err != nil {
			t.Fatalf("register object source: %v %s", err, out)
		}
	}
	feed := []byte("192.0.2.0/24\n2001:db8:4::/64\n")
	pin, err := compiler.NormalizeIPRuleSource("tenant-a", domain.IPRuleSourceVersion{SourceID: "import-a", GroupID: "imported", Format: compiler.IPRuleSourceFormat, UpstreamVersion: "upstream-1", UpstreamDigest: serveTestDigest(feed), ImportedAt: time.Now().UTC().Format(time.RFC3339)}, feed)
	if err != nil {
		t.Fatal(err)
	}
	registration := domain.ObjectLibrarySourcesRegistration{SchemaVersion: domain.ObjectLibrarySourcesVersion, TenantID: "tenant-a", LibraryID: libraryA, Generation: 1, Sources: domain.IPRuleSourceSnapshot{SchemaVersion: compiler.IPRuleSourcesCompileSchema, TenantID: "tenant-a", Sources: []domain.IPRuleSourceVersion{pin}}}
	register(registration)
	register(domain.ObjectLibrarySourcesRegistration{SchemaVersion: domain.ObjectLibrarySourcesVersion, TenantID: "tenant-b", LibraryID: libraryB, Generation: 1, Sources: domain.IPRuleSourceSnapshot{SchemaVersion: compiler.IPRuleSourcesCompileSchema, TenantID: "tenant-b", Sources: []domain.IPRuleSourceVersion{}}})
	// The browser can discover an authorized, unpublished library and choose
	// actual registered sources without knowing the non-reversible resource ID.
	{
		code, body := serveTestRequest(t, ctx, first, http.MethodGet, "/v1/console/resources?tenantId=tenant-a", nil, false)
		var directory v1.ListConsoleResourcesResponse
		if code != 200 || protojson.Unmarshal(body, &directory) != nil {
			t.Fatalf("object directory HTTP %d: %s", code, body)
		}
		discovered := false
		for _, item := range directory.Resources {
			if item.ResourceId == resources["tenant-a"] {
				discovered = item.LibraryId == libraryA && item.Kind == "object-library" && item.Revision != nil && *item.Revision == 0 && item.Availability == "unpublished"
			}
			if item.LibraryId == libraryB {
				t.Fatal("object directory crossed tenant scope")
			}
		}
		if !discovered {
			t.Fatal("registered unpublished library is not selectable")
		}
		sourcePath := "/v1/object-library/sources?" + (url.Values{"tenantId": {"tenant-a"}, "libraryId": {libraryA}}).Encode()
		code, body = serveTestRequest(t, ctx, second, http.MethodGet, sourcePath, nil, false)
		var catalog v1.GetObjectLibrarySourcesResponse
		if code != 200 || protojson.Unmarshal(body, &catalog) != nil || catalog.LibraryId != libraryA || catalog.ResourceId != resources["tenant-a"] || catalog.SourceGeneration != 1 || len(catalog.Sources) != 1 || catalog.Sources[0].Reference.UpstreamSha256 != pin.UpstreamDigest || catalog.Sources[0].PrefixCount != 2 {
			t.Fatalf("registered source catalog HTTP %d: %s", code, body)
		}
		if code, _ := serveTestRequest(t, ctx, first, http.MethodGet, sourcePath+"&libraryId=another", nil, false); code != 400 {
			t.Fatalf("ambiguous source query accepted: %d", code)
		}
		wrongScope := "/v1/object-library/sources?" + (url.Values{"tenantId": {"tenant-a"}, "libraryId": {libraryB}}).Encode()
		if code, _ := serveTestRequest(t, ctx, first, http.MethodGet, wrongScope, nil, false); code != 403 {
			t.Fatalf("source catalog crossed authorized resource: %d", code)
		}
	}
	if catalogConsoleFixture() {
		waitCatalogConsole(t, ctx)
		return
	}
	configuration := &v1.ObjectLibraryConfig{SchemaVersion: domain.ObjectLibraryIntentVersion,
		AddressGroups: []*v1.ObjectLibraryAddressGroup{{Id: "local", Members: []*v1.ObjectLibraryAddressMember{{Id: "stable", Value: &v1.ObjectLibraryAddressMember_Prefix{Prefix: "203.0.113.0/24"}}}}},
		RuleSources:   []*v1.ObjectLibraryRuleSource{{SourceId: pin.SourceID, GroupId: pin.GroupID, UpstreamVersion: pin.UpstreamVersion, UpstreamSha256: pin.UpstreamDigest}}}
	preview := &v1.PreviewObjectLibraryRequest{TenantId: "tenant-a", LibraryId: libraryA, Library: configuration, Precondition: &v1.PreviewObjectLibraryRequest_CreateIfAbsent{CreateIfAbsent: true}}
	var plan v1.PreviewObjectLibraryResponse
	call(first, "/v1/object-library:preview", preview, &plan, 200)
	if plan.Effect != v1.ObjectLibraryEffect_OBJECT_LIBRARY_EFFECT_CONFIGURATION_ONLY || plan.SourceGeneration != 1 || len(plan.Changes) != 2 {
		t.Fatal("object preview lost configuration effect or exact changes")
	}
	request := &v1.SubmitObjectLibraryRequest{TenantId: preview.TenantId, LibraryId: libraryA, Library: configuration, RequestId: "objects-create", IdempotencyKey: "objects-create", PlanHash: plan.PlanHash, Precondition: &v1.SubmitObjectLibraryRequest_CreateIfAbsent{CreateIfAbsent: true}}
	var created v1.SubmitObjectLibraryResponse
	call(first, "/v1/object-library:submit", request, &created, 200)
	var replay v1.SubmitObjectLibraryResponse
	request.RequestId = "objects-response-lost-retry"
	call(second, "/v1/object-library:submit", request, &replay, 200)
	if !proto.Equal(&created, &replay) || get(second, "tenant-a", libraryA, 200).Revision != 1 {
		t.Fatal("cross-process object replay diverged")
	}
	other := proto.Clone(configuration).(*v1.ObjectLibraryConfig)
	otherPreview := &v1.PreviewObjectLibraryRequest{TenantId: "tenant-b", LibraryId: libraryB, Library: other, Precondition: &v1.PreviewObjectLibraryRequest_CreateIfAbsent{CreateIfAbsent: true}}
	call(second, "/v1/object-library:preview", otherPreview, nil, 412)
	other.RuleSources = nil
	var otherPlan v1.PreviewObjectLibraryResponse
	call(second, "/v1/object-library:preview", otherPreview, &otherPlan, 200)
	var otherCreated v1.SubmitObjectLibraryResponse
	call(second, "/v1/object-library:submit", &v1.SubmitObjectLibraryRequest{TenantId: "tenant-b", LibraryId: libraryB, Library: other, RequestId: "other-objects", IdempotencyKey: "other-objects", PlanHash: otherPlan.PlanHash, Precondition: &v1.SubmitObjectLibraryRequest_CreateIfAbsent{CreateIfAbsent: true}}, &otherCreated, 200)
	get(first, "tenant-b", libraryA, 403)
	get(first, "tenant-b", libraryB, 200)
	// A separately granted certificate uses the generated shared-listener RPC.
	grpcClient := v1.NewObjectLibraryServiceClient(roleBindingMachineConnection(t, objectLibrarySecondGRPC, serverPEM, machines.authorized))
	configuration.AddressGroups[0].Members[0].Value = &v1.ObjectLibraryAddressMember_Prefix{Prefix: "198.51.100.0/24"}
	grpcPlan, err := grpcClient.PreviewObjectLibrary(ctx, &v1.PreviewObjectLibraryRequest{TenantId: "tenant-a", LibraryId: libraryA, Library: configuration, Precondition: &v1.PreviewObjectLibraryRequest_ExpectedRevision{ExpectedRevision: 1}})
	if err != nil || len(grpcPlan.Changes) != 1 || grpcPlan.Changes[0].Kind != v1.ObjectLibraryChangeKind_OBJECT_LIBRARY_CHANGE_KIND_UPDATED {
		t.Fatalf("generated mTLS object preview: %v", err)
	}
	grpcCreated, err := grpcClient.SubmitObjectLibrary(ctx, &v1.SubmitObjectLibraryRequest{TenantId: "tenant-a", LibraryId: libraryA, Library: configuration, RequestId: "machine-objects", IdempotencyKey: "machine-objects", PlanHash: grpcPlan.PlanHash, Precondition: &v1.SubmitObjectLibraryRequest_ExpectedRevision{ExpectedRevision: 1}})
	if err != nil || grpcCreated.Revision != 2 {
		t.Fatalf("generated mTLS object commit: %v", err)
	}
	denied := v1.NewObjectLibraryServiceClient(roleBindingMachineConnection(t, objectLibraryFirstGRPC, serverPEM, machines.unassigned))
	if _, err := denied.GetObjectLibrary(ctx, &v1.GetObjectLibraryRequest{TenantId: "tenant-a", LibraryId: libraryA}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ungranted certificate read object library: %v", err)
	}
	configuration.AddressGroups[0].Members[0].Value = &v1.ObjectLibraryAddressMember_Prefix{Prefix: "198.18.0.0/15"}
	preview.Precondition = &v1.PreviewObjectLibraryRequest_ExpectedRevision{ExpectedRevision: 2}
	call(first, "/v1/object-library:preview", preview, &plan, 200)
	registration.Generation = 2
	register(registration)
	update := &v1.SubmitObjectLibraryRequest{TenantId: "tenant-a", LibraryId: libraryA, Library: configuration, RequestId: "stale-objects", IdempotencyKey: "stale-objects", PlanHash: plan.PlanHash, Precondition: &v1.SubmitObjectLibraryRequest_ExpectedRevision{ExpectedRevision: 2}}
	call(second, "/v1/object-library:submit", update, nil, 409)
	call(second, "/v1/object-library:preview", preview, &plan, 200)
	update.PlanHash = plan.PlanHash
	type outcome struct {
		code    int
		body    []byte
		request *v1.SubmitObjectLibraryRequest
		err     error
	}
	results := make(chan outcome, 2)
	for index, client := range []*http.Client{first, second} {
		candidate := proto.Clone(update).(*v1.SubmitObjectLibraryRequest)
		candidate.RequestId = []string{"object-race-a", "object-race-b"}[index]
		candidate.IdempotencyKey = candidate.RequestId
		raw, err := protojson.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			code, body, err := serveTestExchange(ctx, client, http.MethodPost, "/v1/object-library:submit", raw, true)
			results <- outcome{code, body, candidate, err}
		}()
	}
	wins, conflicts := 0, 0
	var winner outcome
	for range 2 {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.code == 200 {
			wins++
			winner = result
		} else if result.code == 409 {
			conflicts++
		} else {
			t.Fatalf("object concurrent HTTP %d: %s", result.code, result.body)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("dual serve CAS: %d wins %d conflicts", wins, conflicts)
	}
	var committed v1.SubmitObjectLibraryResponse
	if protojson.Unmarshal(winner.body, &committed) != nil || committed.Revision != 3 {
		t.Fatal("object race winner did not publish third revision")
	}
	current, err := grpcClient.GetObjectLibrary(ctx, &v1.GetObjectLibraryRequest{TenantId: "tenant-a", LibraryId: libraryA})
	if err != nil || current.Revision != 3 {
		t.Fatalf("mTLS current revision: %v", err)
	}
	query := url.Values{"tenantId": {"tenant-a"}, "resourceId": {resources["tenant-a"]}, "workId": {committed.WorkId}}
	code, body := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/commit-work/artifact?"+query.Encode(), nil, false)
	var artifact v1.GetCommitWorkArtifactResponse
	if code != 200 || protojson.Unmarshal(body, &artifact) != nil {
		t.Fatalf("object Work artifact HTTP %d: %s", code, body)
	}
	if compiled, err := compiler.VerifyObjectLibraryRelease(artifact.Artifact, "tenant-a", resources["tenant-a"], artifact.PlanHash); err != nil || compiled.Reference().Revision != 3 || compiled.Reference().Digest != current.ContentDigest {
		t.Fatalf("public Work lost exact library reference: %v", err)
	}
	registration.Generation, registration.Sources.Sources[0].UpstreamVersion = 3, "upstream-2"
	register(registration)
	call(first, "/v1/object-library:submit", winner.request, &replay, 200)
	if replay.WorkId != committed.WorkId || replay.Revision != 3 {
		t.Fatal("historical object retry refreshed its source or created Work")
	}
	preview.Precondition = &v1.PreviewObjectLibraryRequest_ExpectedRevision{ExpectedRevision: 3}
	call(first, "/v1/object-library:preview", preview, nil, 412)
	change := changes["tenant-a"]
	change.OperationID, change.ExpectedRevision = "objects-revoke", 2
	filtered := []commitpolicy.Grant{}
	for _, grant := range change.Commit {
		if grant.Actor != actor || grant.Resource != resources["tenant-a"] {
			filtered = append(filtered, grant)
		}
	}
	change.Commit = filtered
	runServeTestAuthorize(t, ctx, dir, operator, change, 3)
	call(second, "/v1/object-library:submit", winner.request, nil, 403)
	get(second, "tenant-a", libraryA, 200)
	get(first, "tenant-b", libraryB, 200)
	t.Log("real Ory session and PostgreSQL grant publication, isolated dual etcd, two serve processes, actual source registration CLI, generated mTLS library RPC, both tenants, scoped source pins, Work/artifact references, generation freshness, CAS, exact cross-process replay and revocation; configuration only, no native installation or browser UI claimed")
}
