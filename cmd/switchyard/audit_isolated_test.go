//go:build switchyard_isolated_test

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/domain"
)

const auditFirstGRPC = "127.0.0.1:8573"
const auditSecondGRPC = "127.0.0.1:8574"

func serveTestAudit(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, first, second *http.Client,
	serverPEM []byte, machines serveTestMachineCertificates, initial grantadmin.Change, actor string,
	firstReplica, secondReplica serveTestReplica, intent *clientv3.Client, resource string, grantRevision, commits uint64, mutation v1.AuditMutation,
) {
	t.Helper()
	tenant := initial.TenantID
	machine := "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0])
	const otherResource = "audit-empty"
	const legacyResource = "audit-legacy-policy"
	legacyIDs := seedAuditLegacyHistory(t, ctx, intent, config.ETCD.Root, tenant, legacyResource)
	for _, principal := range []string{actor, machine} {
		for _, operation := range []string{domain.AuthOperationAuditList, domain.AuthOperationAuditGet} {
			initial.Read = append(initial.Read, policy.Grant{Actor: principal, Resource: resource, Operation: operation})
		}
	}
	for _, testResource := range []string{otherResource, legacyResource} {
		initial.Read = append(initial.Read, policy.Grant{Actor: actor, Resource: testResource, Operation: domain.AuthOperationAuditList},
			policy.Grant{Actor: actor, Resource: testResource, Operation: domain.AuthOperationAuditGet})
	}
	initial.OperationID, initial.ExpectedRevision = "audit-read-grants", grantRevision
	runServeTestAuthorize(t, ctx, dir, operator, initial, grantRevision+1)

	auditHTTP := func(client *http.Client, path string, values url.Values, want int, out proto.Message) {
		t.Helper()
		code, raw := serveTestRequest(t, ctx, client, http.MethodGet, path+"?"+values.Encode(), nil, false)
		if code != want || out != nil && protojson.Unmarshal(raw, out) != nil {
			t.Fatalf("audit HTTP %s status %d, want %d: %s", path, code, want, raw)
		}
	}
	listHTTP := func(client *http.Client, tenantID, resourceID, token string, want int) *v1.ListAuditEventsResponse {
		t.Helper()
		query := url.Values{"tenantId": {tenantID}, "resourceId": {resourceID}, "pageSize": {"1"}}
		if token != "" {
			query.Set("pageToken", token)
		}
		response := new(v1.ListAuditEventsResponse)
		if want != http.StatusOK {
			auditHTTP(client, "/v1/audit/events", query, want, nil)
			return nil
		}
		auditHTTP(client, "/v1/audit/events", query, want, response)
		return response
	}
	firstPage := listHTTP(first, tenant, resource, "", 200)
	if len(firstPage.Events) != 1 || firstPage.NextPageToken == "" {
		t.Fatal("audit did not paginate real change history")
	}
	peerPage := listHTTP(second, tenant, resource, "", 200)
	if !proto.Equal(firstPage, peerPage) {
		t.Fatal("audit replicas disagree on the same page")
	}
	firstMachine := v1.NewAuditServiceClient(roleBindingMachineConnection(t, auditFirstGRPC, serverPEM, machines.authorized))
	peerMachine := v1.NewAuditServiceClient(roleBindingMachineConnection(t, auditSecondGRPC, serverPEM, machines.authorized))
	for _, client := range []v1.AuditServiceClient{firstMachine, peerMachine} {
		page, err := client.ListAuditEvents(ctx, &v1.ListAuditEventsRequest{TenantId: tenant, ResourceId: resource, PageSize: 1})
		if err != nil || !proto.Equal(firstPage, page) {
			t.Fatalf("formal mTLS audit and HTTPS disagree: %v", err)
		}
	}
	unassigned := v1.NewAuditServiceClient(roleBindingMachineConnection(t, auditSecondGRPC, serverPEM, machines.unassigned))
	if _, err := unassigned.ListAuditEvents(ctx, &v1.ListAuditEventsRequest{TenantId: tenant, ResourceId: resource}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unassigned mTLS principal discovered audit: %v", err)
	}
	listHTTP(second, "tenant-b", resource, "", 403)
	listHTTP(first, "tenant-stranger", resource, "", 403)
	if empty := listHTTP(first, tenant, otherResource, "", 200); len(empty.Events) != 0 || empty.NextPageToken != "" {
		t.Fatal("empty exact scope disclosed a neighboring resource")
	}
	listHTTP(first, tenant, otherResource, firstPage.NextPageToken, 400)
	legacyPage := listHTTP(first, tenant, legacyResource, "", 200)
	if len(legacyPage.Events) != 1 || legacyPage.NextPageToken == "" || legacyPage.Events[0].EventId != legacyIDs[1] ||
		legacyPage.Events[0].Authorization != nil || legacyPage.Events[0].BaselineRevision != nil ||
		legacyPage.Events[0].Mutation != v1.AuditMutation_AUDIT_MUTATION_UNSPECIFIED {
		t.Fatal("legacy audit metadata was invented or lost")
	}
	legacyLast := listHTTP(second, tenant, legacyResource, legacyPage.NextPageToken, 200)
	if len(legacyLast.Events) != 1 || legacyLast.Events[0].EventId != legacyIDs[0] || legacyLast.NextPageToken != "" {
		t.Fatal("legacy data without a Work index could not be paginated")
	}

	// Add a durable event from the peer while the earlier page is open.
	newAttempt := &v1.SubmitIntentRequest{TenantId: tenant, ResourceId: resource, RequestId: "audit-after-first-page", IdempotencyKey: "audit-after-first-page",
		IntentJson: []byte(`{}`), Precondition: &v1.SubmitIntentRequest_CreateIfAbsent{CreateIfAbsent: true}}
	raw, err := protojson.Marshal(newAttempt)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := serveTestRequest(t, ctx, second, http.MethodPost, "/v1/intent:submit", raw, true); code != 403 {
		t.Fatalf("expected a new persisted denial, got %d: %s", code, body)
	}
	fresh := listHTTP(first, tenant, resource, "", 200)
	if len(fresh.Events) != 1 || fresh.Events[0].RequestId != newAttempt.RequestId || fresh.Events[0].Result != v1.AuditResult_AUDIT_RESULT_REJECTED {
		t.Fatal("newly opened page did not observe the peer's denial")
	}

	events := map[string]*v1.AuditEvent{}
	var newestCommit *v1.AuditEvent
	var denies int
	expectedRevision := commits
	for page := firstPage; ; page = listHTTP(second, tenant, resource, page.NextPageToken, 200) {
		if len(events) > 30 || len(page.Events) != 1 {
			t.Fatal("audit cursor did not advance")
		}
		event := page.Events[0]
		if events[event.EventId] != nil || event.TenantId != tenant || event.ResourceId != resource || event.Mutation != mutation ||
			event.RequestId == "" || len(event.RequestDigest) != 64 || len(event.CandidateDigest) != 64 || event.BaselineRevision == nil ||
			event.Authorization == nil || event.Authorization.Revision == 0 || event.Authorization.AuthorityEpoch != config.Recovery.Epoch ||
			len(event.Authorization.StateDigest) != 64 || len(event.Authorization.PolicyDigest) != 64 {
			t.Fatalf("audit lost scope or request/authorization provenance: %+v", event)
		}
		events[event.EventId] = event
		switch event.Result {
		case v1.AuditResult_AUDIT_RESULT_COMMITTED:
			if event.Revision != expectedRevision || *event.BaselineRevision != event.Revision-1 || event.EventId != event.WorkId ||
				len(event.PlanHash) != 64 || len(event.ArtifactDigest) != 64 || !event.Authorization.Allowed || event.Fault != nil {
				t.Fatalf("audit lost the exact publication: %+v", event)
			}
			if newestCommit == nil {
				newestCommit = event
			}
			expectedRevision--
		case v1.AuditResult_AUDIT_RESULT_REJECTED:
			if event.WorkId != "" || event.Revision != 0 || event.Fault.GetCode() == "" {
				t.Fatalf("rejection was projected as publication: %+v", event)
			}
			if event.Fault.Code == "permission-denied" && event.ActorId == actor && event.Authorization.Revision == grantRevision &&
				!event.Authorization.Allowed {
				denies++
			}
		default:
			t.Fatalf("unexpected audit result: %+v", event)
		}
		if page.NextPageToken == "" {
			break
		}
	}
	if expectedRevision != 0 || newestCommit == nil || denies != 1 {
		t.Fatalf("history missing publication or exact known denial (remaining revisions %d, denials %d)", expectedRevision, denies)
	}
	query := url.Values{"tenantId": {tenant}, "resourceId": {resource}, "eventId": {newestCommit.EventId}}
	var detail v1.GetAuditEventResponse
	auditHTTP(second, "/v1/audit/event", query, 200, &detail)
	if !proto.Equal(newestCommit, detail.Event) {
		t.Fatal("exact audit detail and list disagree")
	}
	machineDetail, err := peerMachine.GetAuditEvent(ctx, &v1.GetAuditEventRequest{TenantId: tenant, ResourceId: resource, EventId: newestCommit.EventId})
	if err != nil || !proto.Equal(&detail, machineDetail) {
		t.Fatalf("mTLS exact audit detail mismatch: %v", err)
	}
	query.Set("resourceId", otherResource)
	auditHTTP(first, "/v1/audit/event", query, 404, nil)
	query.Set("tenantId", "tenant-b")
	auditHTTP(first, "/v1/audit/event", query, 403, nil)

	initial.OperationID, initial.ExpectedRevision = "audit-read-revoke", grantRevision+1
	var remaining []policy.Grant
	for _, grant := range initial.Read {
		if grant.Operation != domain.AuthOperationAuditGet && grant.Operation != domain.AuthOperationAuditList {
			remaining = append(remaining, grant)
		}
	}
	initial.Read = remaining
	runServeTestAuthorize(t, ctx, dir, operator, initial, grantRevision+2)
	listHTTP(second, tenant, resource, firstPage.NextPageToken, 403)
	if _, err := firstMachine.ListAuditEvents(ctx, &v1.ListAuditEventsRequest{TenantId: tenant, ResourceId: resource, PageToken: firstPage.NextPageToken}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("revoked machine retained a prior page: %v", err)
	}

	pool, err := pgxpool.New(ctx, config.Postgres.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	canonicalProjection := func() bool {
		var count int
		var payload []byte
		var event domain.AuditEvent
		return pool.QueryRow(ctx, "SELECT count(*) FROM switchyard_audit.events WHERE tenant_id=$1 AND resource_id=$2",
			tenant, resource).Scan(&count) == nil && count == len(events)+1 &&
			pool.QueryRow(ctx, "SELECT event_data FROM switchyard_audit.events WHERE tenant_id=$1 AND event_id=$2", tenant, newestCommit.EventId).Scan(&payload) == nil &&
			json.Unmarshal(payload, &event) == nil && event.Valid() && event.WorkID == newestCommit.WorkId && event.ArtifactDigest == newestCommit.ArtifactDigest
	}
	waitServeTestWithin(t, ctx, nil, 8*time.Second, "durable audit projection", canonicalProjection)
	for _, replica := range []serveTestReplica{firstReplica, secondReplica} {
		if err := replica.Signal(syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case <-replica.done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if _, err := pool.Exec(ctx, "DELETE FROM switchyard_audit.events WHERE tenant_id=$1 AND resource_id=$2", tenant, resource); err != nil {
		t.Fatal(err)
	}
	startServeTestReplica(t, ctx, dir, config, "127.0.0.1:8443")
	waitServeTestWithin(t, ctx, nil, 8*time.Second, "replayed audit projection", func() bool {
		var count int
		return canonicalProjection() && pool.QueryRow(ctx,
			"SELECT count(*) FROM switchyard_audit.events WHERE tenant_id=$1 AND resource_id=$2", tenant, legacyResource).
			Scan(&count) == nil && count == len(legacyIDs)
	})
	t.Log("two formal replicas verified audit publication and denial, stable concurrent pagination, tenant and resource isolation, revocation across pages, and PostgreSQL replay from etcd")
}

func seedAuditLegacyHistory(t *testing.T, ctx context.Context, intent *clientv3.Client, root, tenant, resource string) [2]string {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	tenantPrefix := root + "/tenants/" + encode([]byte(tenant))
	resourcePrefix := tenantPrefix + "/resources/" + encode([]byte(resource))
	content := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`)
	digest := serveTestDigest(content)
	var ids [2]string
	for i := range ids {
		revision := i + 1
		id := "work-" + serveTestDigest([]byte(fmt.Sprintf("audit-legacy-%d", revision)))
		ids[i] = id
		version := testJSON(t, map[string]any{"tenant_id": tenant, "resource_id": resource, "revision": revision, "content": content, "content_digest": digest})
		current := testJSON(t, map[string]any{"revision": revision, "content_digest": digest, "work_id": id})
		record := map[string]any{"tenant_id": tenant, "resource_id": resource, "revision": revision, "work_id": id}
		work := testJSON(t, record)
		record["actor_id"], record["request_id"], record["request_digest"] = "legacy-actor", fmt.Sprintf("audit-legacy-%d", revision), digest
		ops := []clientv3.Op{
			clientv3.OpPut(fmt.Sprintf("%s/versions/%020d", resourcePrefix, revision), version),
			clientv3.OpPut(resourcePrefix+"/current", current),
			clientv3.OpPut(tenantPrefix+"/work/"+encode([]byte(id)), work),
			clientv3.OpPut(tenantPrefix+"/audit/"+encode([]byte(id)), testJSON(t, record)),
		}
		if revision == 1 {
			ops = append(ops, clientv3.OpPut(resourcePrefix+"/identity", testJSON(t,
				map[string]string{"tenant_id": tenant, "resource_id": resource, "first_work_id": id})))
		}
		if _, err := intent.Txn(ctx).Then(ops...).Commit(); err != nil {
			t.Fatal(err)
		}
	}
	return ids
}
