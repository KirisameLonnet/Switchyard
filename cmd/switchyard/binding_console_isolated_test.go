//go:build switchyard_isolated_test

package main

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func bindingConsoleFixture() bool {
	return os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == inventoryConsoleMode && (consoleDebugMode() || os.Getenv("SWITCHYARD_BINDING_CONSOLE") == "1")
}
func consoleBindingSubjects() []domain.RoleBindingSubject {
	var subjects []domain.RoleBindingSubject
	for _, point := range []string{"access-point/α", "independent-point/β"} {
		subjects = append(subjects, domain.RoleBindingSubject{TenantID: inventoryNativeScope.TenantID, NodeID: inventoryNativeScope.NodeID, IngressPointID: point, SubjectID: "role-" + point})
	}
	return subjects
}
func addConsoleBindingGrants(change *grantadmin.Change, actor string) {
	for _, subject := range consoleBindingSubjects() {
		resource := domain.RoleBindingResourceID(subject)
		change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: resource, Operation: controller.CommitIntentOperation})
		for _, operation := range []string{controller.IntentReadOperation, controller.WorkReadOperation, controller.WorkListOperation} {
			change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: resource, Operation: operation})
		}
	}
}

// Seed real registered inputs and signed inventory through the existing
// operator and authenticated APIs. No installed outcome is fabricated.
func seedConsoleBindingInputs(t *testing.T, ctx context.Context, dir string, config serveConfig, client *http.Client, pem []byte, machines serveTestMachineCertificates, key ed25519.PrivateKey, original domain.SignedInventoryObservation) {
	t.Helper()
	provisioner := filepath.Join(dir, "binding-console-operator.json")
	writeServeTestJSON(t, provisioner, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	connection := roleBindingMachineConnection(t, inventoryFirstGRPC, pem, machines.authorized)
	node := v1.NewNodeInventoryServiceClient(connection)
	for index, subject := range consoleBindingSubjects() {
		proof := original
		if index > 0 {
			observation := original.Observation
			observation.Scope.IngressPointID = subject.IngressPointID
			observation.Source.NativeKey = "binding-fixture"
			observation.Snapshot.Interfaces = []domain.InventoryInterface{original.Observation.Snapshot.Interfaces[index]}
			observation.SnapshotHash, _ = observation.Snapshot.Hash()
			observation.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
			var err error
			proof, err = domain.SignInventoryObservation(observation, key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = node.RecordInventoryObservation(ctx, &v1.RecordInventoryObservationRequest{SignedObservation: []byte(testJSON(t, proof))}); err != nil {
				t.Fatal(err)
			}
		}
		observation := proof.Observation
		iface := observation.Snapshot.Interfaces[0]
		confirm := &v1.ConfirmInterfaceIdentityRequest{TenantId: subject.TenantID, NodeId: subject.NodeID, NamespaceId: observation.Scope.NamespaceID, IngressPointId: subject.IngressPointID, SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: observation.Source.NativeKey, InterfaceId: iface.InterfaceID, OperationId: "console-binding-confirm-" + subject.SubjectID, ObservationSha256: serveTestDigest([]byte(testJSON(t, proof)))}
		body, err := protojson.Marshal(confirm)
		if err != nil {
			t.Fatal(err)
		}
		if code, _ := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/inventory/interface:confirm", body, true); code != 200 {
			t.Fatalf("binding interface seed: %d", code)
		}
		ref := domain.InventoryInterfaceReference{Scope: observation.Scope, Source: observation.Source, InterfaceID: iface.InterfaceID}
		inputs := serveBindingInputs(t, subject, ref, iface.NativeName, "console_binding_"+string(rune('a'+index)), 1)
		file := filepath.Join(dir, "binding-console-inputs.json")
		writeServeTestJSON(t, file, inputs)
		if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "register-compilation-inputs", "--config", provisioner, "--inputs", file).CombinedOutput(); err != nil {
			t.Fatalf("binding inputs: %v %s", err, out)
		}
	}
}
