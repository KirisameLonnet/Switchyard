package nativeimport

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestNativeImportBrokerKeepsJobsAtTheirRegisteredNodeAndActor(t *testing.T) {
	broker := NewBroker()
	scope := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "node", NamespaceID: "root"}
	other := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: "other", NamespaceID: "root"}
	const format = "bird-static.v1"
	const certificate = "node-cert"
	makeJob := func() browserJob {
		return browserJob{actor: "user", scope: scope, resource: "policy", task: compiler.NativeImportTask{
			Catalog: compiler.NativeImportCatalogRequest{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
				Format: format, Subjects: []compiler.NativeImportSubject{{InterfaceKey: "lan", Device: "eth0", Source: netip.MustParsePrefix("10.9.0.10/32")}},
				Egresses: []compiler.NativeImportEgress{{ID: "selected", Device: "tun0", InterfaceKey: "tun0"}}},
		}}
	}
	if _, err := broker.enqueue(makeJob()); !errors.Is(err, errUnavailable) {
		t.Fatal("offline source accepted", err)
	}
	if task, err := broker.claim(scope, certificate, []string{format}); err != nil || len(task) != 0 {
		t.Fatal("unexpected task on registration", err)
	}
	job, err := broker.enqueue(makeJob())
	if err != nil {
		t.Fatal(err)
	}
	if task, err := broker.claim(other, "other-cert", []string{format}); err != nil || len(task) != 0 {
		t.Fatal("another node received the mapped task", err)
	}
	if _, err := broker.lookup("tenant", "other-user", job.task.ID); !errors.Is(err, errNotFound) {
		t.Fatal("another user received the job", err)
	}
	taskRaw, err := broker.claim(scope, certificate, []string{format})
	var task compiler.NativeImportTask
	if err != nil || json.Unmarshal(taskRaw, &task) != nil || task.ID != job.task.ID {
		t.Fatal("correct node did not receive the job", err)
	}
	result := compiler.ExecuteNativeImportTask(task, []byte(`protocol static routes { ipv4; route 0.0.0.0/0 via "tun0"; }`))
	raw, _ := json.Marshal(result)
	if err := broker.report(scope, "other-cert", result, raw); !errors.Is(err, errNotFound) {
		t.Fatal("a certificate that did not claim the job could report", err)
	}
	for range 2 {
		if err := broker.report(scope, certificate, result, raw); err != nil {
			t.Fatal("report or exact ACK-loss retry failed", err)
		}
	}
	got, err := broker.lookup("tenant", "user", job.task.ID)
	if err != nil || got.result == nil || got.result.Catalog == nil || len(got.result.Catalog.Rows) != 1 {
		t.Fatal("the authorized actor did not receive the inspected rules", err)
	}
}
