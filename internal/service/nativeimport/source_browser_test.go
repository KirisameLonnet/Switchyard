package nativeimport

import (
	"encoding/json"
	"errors"
	"testing"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
)

func TestNativeImportBrowserOwnsSelectionBeforeMappings(t *testing.T) {
	request := &v1.StartNativePolicyImportRequest{TenantId: "tenant", NodeId: "router", NamespaceId: "root",
		SourceId: "bird-static.v1", SourceOnly: true}
	job, subjects, err := nativeJobRequest(request)
	if err != nil || len(subjects) > 0 || job.resource != "" || !job.task.SourceOnly {
		t.Fatalf("invalid source-only job: %+v %v", job.task, err)
	}
	request.PolicyResourceId = "should-not-be-required"
	if _, _, err := nativeJobRequest(request); !errors.Is(err, errInvalid) {
		t.Fatal("source-only stage accepted unrelated policy fields")
	}
	job.actor = "actor"
	broker := NewBroker()
	_, _ = broker.claim(job.scope, "node-cert", []string{request.SourceId})
	source, err := broker.enqueue(job)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = broker.claim(job.scope, "node-cert", []string{request.SourceId})
	inspected := compiler.ExecuteNativeImportTask(source.task, []byte(`protocol static source { ipv4; route 0.0.0.0/0 via "tun0"; }`))
	if inspected.Catalog == nil || len(inspected.Catalog.Rows) != 1 {
		t.Fatalf("inspect rules: %+v", inspected)
	}
	wire, _ := json.Marshal(inspected)
	if err := broker.report(source.scope, "node-cert", inspected, wire); err != nil {
		t.Fatal(err)
	}
	copy := job
	copy.resource = "draft"
	copy.task.Fingerprint, copy.task.Selections = inspected.Catalog.Fingerprint, []string{inspected.Catalog.Rows[0].SelectionID}
	browser := Browser{broker: broker}
	if err := browser.checkSourceSelections(t.Context(), copy, source.task.ID); err != nil {
		t.Fatal("same actor, exact node source and original selection rejected", err)
	}
	copy.actor = "other-actor"
	if err := browser.checkSourceSelections(t.Context(), copy, source.task.ID); !errors.Is(err, errStale) {
		t.Fatal("native rule selection crossed actors", err)
	}
}
