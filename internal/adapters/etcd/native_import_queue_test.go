package etcd

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/nativeimport"
)

func TestNativeImportQueueSharesScopedJobsBetweenControllerReplicas(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	const actor, format = "operator", "bird-static.v1"
	scope := f.scope.NodeRecoveryScope
	other := scope
	other.NamespaceID = "other"
	first, second, unrelated := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	principals := map[string]domain.NodeRecoveryScope{first: scope, second: scope, unrelated: other}
	browser, err := NewNativeImportQueue(f.store, principals)
	if err != nil {
		t.Fatal(err)
	}
	replicaStore, err := NewFencedCommitStore(f.ctx, f.primary, f.root, f.store.writer, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewNativeImportQueue(replicaStore, principals)
	if err != nil {
		t.Fatal(err)
	}
	first, second, unrelated = "mtls:v1:"+first, "mtls:v1:"+second, "mtls:v1:"+unrelated
	fence := publishEnrollmentGrant(t, f, actor)
	newJob := func(id string) nativeimport.BrokerJob {
		return nativeimport.BrokerJob{Scope: scope, Actor: actor, Fence: fence, Started: time.Now().UTC(),
			Task: compiler.NativeImportTask{ID: id, SourceOnly: true,
				Catalog: compiler.NativeImportCatalogRequest{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Format: format}}}
	}

	job := newJob(strings.Repeat("4", 64))
	if err := browser.EnqueueNativeImport(f.ctx, job); !errors.Is(err, nativeimport.ErrBrokerUnavailable) {
		t.Fatalf("offline enqueue: %v", err)
	}
	if task, err := node.PollNativeImport(f.ctx, scope, first, []string{format}); err != nil || len(task) != 0 {
		t.Fatalf("initial advertisement: %q %v", task, err)
	}
	if sources, online, err := browser.NativeImportSources(f.ctx, scope, fence); err != nil || !online || len(sources) != 1 || sources[0] != format {
		t.Fatalf("shared heartbeat: %v %v %v", sources, online, err)
	}
	if err := browser.EnqueueNativeImport(f.ctx, job); err != nil {
		t.Fatalf("enqueue on another replica: %v", err)
	}
	if _, err := node.ReadNativeImportJob(f.ctx, scope.TenantID, "another-operator", job.Task.ID); !errors.Is(err, nativeimport.ErrBrokerNotFound) {
		t.Fatalf("job visible to wrong actor: %v", err)
	}
	if _, err := node.ReadNativeImportJob(f.ctx, "another-tenant", actor, job.Task.ID); !errors.Is(err, nativeimport.ErrBrokerNotFound) {
		t.Fatalf("job visible to wrong tenant: %v", err)
	}
	for _, requester := range []struct {
		scope domain.NodeRecoveryScope
		cert  string
	}{{other, unrelated}, {scope, first}} {
		formats := []string{format}
		if requester.scope == scope {
			formats = []string{}
		}
		if task, err := node.PollNativeImport(f.ctx, requester.scope, requester.cert, formats); err != nil || len(task) != 0 {
			t.Fatalf("job delivered outside advertised formats or scope: %q %v", task, err)
		}
	}
	var task compiler.NativeImportTask
	taskBytes, err := node.PollNativeImport(f.ctx, scope, first, []string{format})
	if err != nil || json.Unmarshal(taskBytes, &task) != nil || task.ID != job.Task.ID || !task.Valid() {
		t.Fatalf("task on another replica: %q %v", taskBytes, err)
	}
	if taskBytes, err := browser.PollNativeImport(f.ctx, scope, second, []string{format}); err != nil || len(taskBytes) != 0 {
		t.Fatalf("claimed job delivered to another certificate: %q %v", taskBytes, err)
	}
	result := compiler.ExecuteNativeImportTask(task, []byte(`protocol static routes { ipv4; route 0.0.0.0/0 via "tun0"; }`))
	wire, _ := json.Marshal(result)
	digest := digestBytes(wire)
	if err := browser.ReportNativeImport(f.ctx, scope, second, result, digest); !errors.Is(err, nativeimport.ErrBrokerNotFound) {
		t.Fatalf("result accepted from wrong certificate: %v", err)
	}
	leaseOn := func(key string) clientv3.LeaseID {
		t.Helper()
		reply, err := f.primary.Get(f.ctx, key)
		if err != nil || len(reply.Kvs) != 1 || reply.Kvs[0].Lease == 0 {
			t.Fatalf("temporary record %s: %v", key, err)
		}
		return clientv3.LeaseID(reply.Kvs[0].Lease)
	}
	jobLease := leaseOn(browser.jobKey(task.ID))
	if leaseOn(browser.scopeIndex(scope)+task.ID) != jobLease || leaseOn(browser.claimKey(task.ID)) == jobLease {
		t.Fatal("scope index or claim has an incorrect lifetime")
	}
	if err := node.ReportNativeImport(f.ctx, scope, first, result, digest); err != nil {
		t.Fatalf("report: %v", err)
	}
	if err := browser.ReportNativeImport(f.ctx, scope, first, result, digest); err != nil {
		t.Fatalf("exact report retry routed to another replica: %v", err)
	}
	if err := browser.ReportNativeImport(f.ctx, scope, first, result, strings.Repeat("5", 64)); !errors.Is(err, nativeimport.ErrBrokerStale) {
		t.Fatalf("changed report accepted: %v", err)
	}
	seen, err := browser.ReadNativeImportJob(f.ctx, scope.TenantID, actor, task.ID)
	if err != nil || seen.Result == nil || seen.Result.Catalog == nil || len(seen.Result.Catalog.Rows) != 1 {
		t.Fatalf("browser failed to read native summary: %+v %v", seen.Result, err)
	}
	if leaseOn(browser.jobKey(task.ID)) != jobLease {
		t.Fatal("report extended the job lifetime")
	}
	if _, err := f.primary.Revoke(f.ctx, jobLease); err != nil {
		t.Fatal(err)
	}
	if _, err := browser.ReadNativeImportJob(f.ctx, scope.TenantID, actor, task.ID); !errors.Is(err, nativeimport.ErrBrokerNotFound) {
		t.Fatalf("expired catalog still visible: %v", err)
	}

	pending := newJob(strings.Repeat("6", 64))
	if err := browser.EnqueueNativeImport(f.ctx, pending); err != nil {
		t.Fatal(err)
	}
	if updated := publishEnrollmentGrant(t, f, actor); updated == fence {
		t.Fatal("test did not change authorization revision")
	}
	if _, _, err := browser.NativeImportSources(f.ctx, scope, fence); !errors.Is(err, controller.ErrAuthorizationChanged) {
		t.Fatalf("stale authorization disclosed node state: %v", err)
	}
	if task, err := node.PollNativeImport(f.ctx, scope, first, []string{format}); err != nil || len(task) != 0 {
		t.Fatalf("job with stale authorization was claimed: %q %v", task, err)
	}
}
