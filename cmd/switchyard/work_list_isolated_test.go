//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
)

func assertServeWorkPages(t *testing.T, ctx context.Context, root string, store *clientv3.Client,
	first, peer *http.Client, original, latest string,
) {
	t.Helper()
	const tenant, legacy = "tenant-a", "legacy-policy"
	query := func(client *http.Client, tenant, resource, params string, wanted int) *v1.ListCommitWorkResponse {
		t.Helper()
		path := "/v1/commit-works?tenantId=" + tenant + "&resourceId=" + resource + params
		code, raw := serveTestRequest(t, ctx, client, http.MethodGet, path, nil, false)
		if code != wanted {
			t.Fatalf("list Work received HTTP %d, wanted %d: %s", code, wanted, raw)
		}
		if wanted != http.StatusOK {
			if bytes.Contains(raw, []byte("work-")) || bytes.Contains(raw, []byte(`"items"`)) || bytes.Contains(raw, []byte(`"nextBeforeRevision"`)) {
				t.Fatalf("list error disclosed Work history: %s", raw)
			}
			return nil
		}
		var response v1.ListCommitWorkResponse
		if err := protojson.Unmarshal(raw, &response); err != nil || response.TenantId != tenant || response.ResourceId != resource {
			t.Fatalf("unexpected Work list envelope: %s", raw)
		}
		return &response
	}
	check := func(page *v1.ListCommitWorkResponse, before uint64, expected ...string) {
		t.Helper()
		if page == nil || page.NextBeforeRevision != before || len(page.Items) != len(expected) {
			t.Fatalf("Work page bounds differ: %v", page)
		}
		for i, id := range expected {
			if page.Items[i].WorkId != id || i > 0 && page.Items[i].Revision+1 != page.Items[i-1].Revision {
				t.Fatalf("Work page order or identity differs: %v", page)
			}
		}
	}
	page := query(first, tenant, "policy", "&pageSize=1", http.StatusOK)
	check(page, 2, latest)
	if len(page.Items[0].PlanHash) != 64 || len(page.Items[0].ArtifactDigest) != 64 {
		t.Fatal("compiled publication metadata was omitted from the Work list")
	}
	check(query(peer, tenant, "policy", "&beforeRevision=2&pageSize=1", http.StatusOK), 0, original)
	query(peer, "tenant-control", "policy", "", http.StatusForbidden)
	query(peer, "tenant-b", "policy", "", http.StatusForbidden)
	query(peer, tenant, "other-policy", "", http.StatusForbidden)
	for _, malformed := range []string{"&resourceId=policy", "&pageSize=1&pageSize=2", "&pageSize=5", "&beforeRevision=02", "&beforeRevision=4", "&unknown=1"} {
		query(peer, tenant, "policy", malformed, http.StatusBadRequest)
	}

	// Write three exact previous-format immutable commit groups into the real
	// isolated etcd. There is no Work ID on the historical version values.
	component := base64.RawURLEncoding.EncodeToString
	tenantRoot := root + "/tenants/" + component([]byte(tenant))
	resourceRoot := tenantRoot + "/resources/" + component([]byte(legacy))
	workKey := func(work string) string { return tenantRoot + "/work/" + component([]byte(work)) }
	content := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[]}`)
	digest := serveTestDigest(content)
	var ids [3]string
	for i := range ids {
		revision := uint64(i + 1)
		id := "work-" + serveTestDigest([]byte(fmt.Sprintf("legacy-seed-%d", revision)))
		ids[i] = id
		record := map[string]any{"tenant_id": tenant, "resource_id": legacy, "revision": revision}
		version := map[string]any{"tenant_id": tenant, "resource_id": legacy, "revision": revision, "content": content, "content_digest": digest}
		current := map[string]any{"revision": revision, "content_digest": digest, "work_id": id}
		record["work_id"] = id
		work := testJSON(t, record)
		record["actor_id"], record["request_id"], record["request_digest"] = "legacy-actor", fmt.Sprintf("legacy-%d", revision), digest
		ops := []clientv3.Op{
			clientv3.OpPut(fmt.Sprintf("%s/versions/%020d", resourceRoot, revision), testJSON(t, version)),
			clientv3.OpPut(resourceRoot+"/current", testJSON(t, current)),
			clientv3.OpPut(workKey(id), work),
			clientv3.OpPut(tenantRoot+"/audit/"+component([]byte(id)), testJSON(t, record)),
		}
		if revision == 1 {
			ops = append(ops, clientv3.OpPut(resourceRoot+"/identity", testJSON(t,
				map[string]string{"tenant_id": tenant, "resource_id": legacy, "first_work_id": id})))
		}
		response, err := store.Txn(ctx).Then(ops...).Commit()
		if err != nil || !response.Succeeded {
			t.Fatalf("failed to create isolated previous-format commit %d: %v", revision, err)
		}
	}
	anchor, err := store.Get(ctx, resourceRoot+"/current")
	if err != nil || len(anchor.Kvs) != 1 {
		t.Fatalf("cannot read old Work history: %v", err)
	}
	if _, err := store.Compact(ctx, anchor.Header.Revision, clientv3.WithCompactPhysical()); err != nil {
		t.Fatalf("could not compact the isolated etcd history: %v", err)
	}
	if _, err := store.Get(ctx, resourceRoot+"/current", clientv3.WithRev(anchor.Header.Revision-1)); err == nil {
		t.Fatal("test did not compact the old MVCC snapshot")
	}
	check(query(first, tenant, legacy, "&pageSize=1", http.StatusOK), 3, ids[2])

	publish := func(expected uint64) string {
		t.Helper()
		id := fmt.Sprintf("work-list-update-%d", expected)
		request := map[string]any{"tenantId": tenant, "resourceId": legacy, "intentJson": content,
			"requestId": id, "idempotencyKey": id, "expectedRevision": strconv.FormatUint(expected, 10)}
		code, raw := serveTestRequest(t, ctx, peer, http.MethodPost, "/v1/intent:submit", []byte(testJSON(t, request)), true)
		var result v1.SubmitIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil || result.GetRevision() != expected+1 || result.WorkId == "" {
			t.Fatalf("formal publish after legacy history returned HTTP %d: %s", code, raw)
		}
		return result.WorkId
	}
	fourth, fifth := publish(3), publish(4)
	indexKey := fmt.Sprintf("%s/work-index/%020d", resourceRoot, 4)
	fourthVersion := fmt.Sprintf("%s/versions/%020d", resourceRoot, 4)
	indexed, err := store.Txn(ctx).Then(clientv3.OpGet(indexKey), clientv3.OpGet(fourthVersion)).Commit()
	if err != nil || len(indexed.Responses) != 2 {
		t.Fatalf("could not read the new Work index: %v", err)
	}
	indexRows, versionRows := indexed.Responses[0].GetResponseRange().Kvs, indexed.Responses[1].GetResponseRange().Kvs
	if len(indexRows) != 1 || len(versionRows) != 1 || string(indexRows[0].Value) != fourth ||
		indexRows[0].CreateRevision != versionRows[0].CreateRevision || bytes.Contains(versionRows[0].Value, []byte(`"work_id"`)) {
		t.Fatal("new Work index must share the commit revision and preserve the old version shape")
	}
	check(query(peer, tenant, legacy, "&beforeRevision=3&pageSize=1", http.StatusOK), 2, ids[1])
	check(query(first, tenant, legacy, "&beforeRevision=2", http.StatusOK), 0, ids[0])
	check(query(first, tenant, legacy, "", http.StatusOK), 2, fifth, fourth, ids[2], ids[1])
	if _, err := store.Delete(ctx, workKey(ids[1])); err != nil {
		t.Fatal(err)
	}
	query(peer, tenant, legacy, "", http.StatusServiceUnavailable)
	check(query(first, tenant, legacy, "&beforeRevision=5&pageSize=1", http.StatusOK), 4, fourth)
	if _, err := store.Put(ctx, indexKey, fifth); err != nil {
		t.Fatal(err)
	}
	query(peer, tenant, legacy, "&beforeRevision=5&pageSize=1", http.StatusServiceUnavailable)
	t.Log("both official HTTPS replicas enumerated only authorized Work; older pages survived publication and MVCC compaction, and missing history or a rewritten index withheld every row")
}
