//go:build switchyard_isolated_test

package main

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/domain"
)

const inventoryConsoleMode = "serve-inventory-console"

func inventoryConsoleOtherScope() domain.NodeRecoveryScope {
	if personalNetworkFixture() {
		return domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "company-router", NamespaceID: "root"}
	}
	return domain.NodeRecoveryScope{TenantID: "tenant-b", NodeID: "边缘-router/β", NamespaceID: "net域/二"}
}

func serveTestInventoryConsole(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, first, second *http.Client, serverPEM []byte, machines serveTestMachineCertificates, initial map[string]grantadmin.Change, actor string, key, otherKey ed25519.PrivateKey) {
	t.Helper()
	scopes := []domain.NodeRecoveryScope{inventoryNativeScope, inventoryConsoleOtherScope()}
	changes := map[string]grantadmin.Change{}
	proofs := map[string]domain.SignedInventoryObservation{}
	provisioner := filepath.Join(dir, "inventory-ui-operator.json")
	writeServeTestJSON(t, provisioner, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	for index, scope := range scopes {
		change := initial[scope.TenantID]
		change.OperationID, change.ExpectedRevision = "inventory-console-grants", 1
		for _, grant := range []policy.Grant{{Actor: actor, Resource: scope.TenantID, Operation: domain.AuthOperationInventoryNodeList}, {Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationInventoryInterfaceList}, {Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationInventorySubjectList}, {Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationInventoryObservationRead}} {
			change.Read = append(change.Read, grant)
		}
		change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationInventoryConfirm})
		if bindingConsoleFixture() && index == 0 {
			addConsoleBindingGrants(&change, actor)
		}
		runServeTestAuthorize(t, ctx, dir, operator, change, 2)
		changes[scope.TenantID] = change
		certificate, signing := machines.authorized, key
		if index == 1 {
			certificate, signing = machines.unassigned, otherKey
		}
		connection := roleBindingMachineConnection(t, inventoryFirstGRPC, serverPEM, certificate)
		defer connection.Close()
		client := v1.NewNodeInventoryServiceClient(connection)
		snapshot := domain.InventorySnapshot{Complete: true, NativeVersion: "fixture-linux-v1", Visibility: domain.SubjectVisibilityUnknown, Interfaces: []domain.InventoryInterface{}}
		for item := 0; item < 9; item++ {
			name := "uplink-" + string(rune('a'+item))
			if index == 1 {
				name = "vlan-" + string(rune('k'+item))
			}
			snapshot.Interfaces = append(snapshot.Interfaces, domain.InventoryInterface{InterfaceID: uuid.NewString(), Identity: domain.InventoryInterfaceUncertain, NativeName: name, NativeDescription: "观察接口 " + name, AddressFamilies: []string{"ipv4", "ipv6"}, Link: domain.InventoryLinkUnknown, MTU: 1500})
		}
		slices.SortFunc(snapshot.Interfaces, func(a, b domain.InventoryInterface) int {
			if a.InterfaceID < b.InterfaceID {
				return -1
			}
			if a.InterfaceID > b.InterfaceID {
				return 1
			}
			return 0
		})
		hash, err := snapshot.Hash()
		if err != nil {
			t.Fatal(err)
		}
		proof, err := domain.SignInventoryObservation(domain.InventoryObservation{SchemaVersion: domain.InventoryObservationVersion, AuthorityID: config.Recovery.AuthorityID, AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, Scope: domain.InventoryObservationScope{NodeRecoveryScope: scope, IngressPointID: "access-point/α"}, Source: domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "kernel"}, BootID: uuid.NewString(), Sequence: 1, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), SnapshotHash: hash, Snapshot: snapshot}, signing)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.RecordInventoryObservation(ctx, &v1.RecordInventoryObservationRequest{SignedObservation: []byte(testJSON(t, proof))}); err != nil {
			t.Fatal(err)
		}
		proofs[scope.TenantID] = proof
		for pointIndex, point := range []string{"access-point/α", "independent-point/β"} {
			alias := "设备别名 " + point
			if bindingConsoleFixture() {
				alias = []string{"终端 A", "终端 A（另一入口）"}[pointIndex]
			}
			if index == 1 {
				alias = "second fleet " + point
			}
			file := filepath.Join(dir, "inventory-ui-subject.json")
			writeServeTestJSON(t, file, etcd.IngressSubjectRegistration{TenantID: scope.TenantID, NodeID: scope.NodeID, IngressPointID: point, SubjectID: "role-" + point, Alias: &alias})
			if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "register-ingress-subject", "--config", provisioner, "--subject", file).CombinedOutput(); err != nil {
				t.Fatalf("register console role: %v %s", err, out)
			}
		}
	}
	data := map[string]any{"first": scopes[0], "second": scopes[1]}
	writeServeTestJSON(t, "/tmp/inventory-console-data.json", data)
	if bindingConsoleFixture() {
		seedConsoleBindingInputs(t, ctx, dir, config, first, serverPEM, machines, key, proofs[scopes[0].TenantID])
	}
	if consoleDebugMode() {
		holdConsoleDebug(t, ctx)
		return
	}
	writeServeTestFile(t, "/tmp/console-ready", []byte("ready\n"))
	revoked := false
	confirmationRevoked := false
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat("/tmp/inventory-console-request-revoke"); !revoked && err == nil {
			change := changes["tenant-a"]
			change.OperationID, change.ExpectedRevision = "inventory-console-revoke", 2
			change.Read = slices.DeleteFunc(slices.Clone(change.Read), func(grant policy.Grant) bool { return grant.Operation == domain.AuthOperationInventoryInterfaceList })
			runServeTestAuthorize(t, ctx, dir, operator, change, 3)
			revoked = true
			writeServeTestFile(t, "/tmp/inventory-console-revoked", []byte("revoked\n"))
		}
		if _, err := os.Stat("/tmp/inventory-console-request-confirm-revoke"); !confirmationRevoked && err == nil {
			change := changes["tenant-b"]
			change.OperationID, change.ExpectedRevision = "inventory-console-confirm-revoke", 2
			change.Commit = slices.DeleteFunc(slices.Clone(change.Commit), func(grant commitpolicy.Grant) bool { return grant.Operation == domain.AuthOperationInventoryConfirm })
			runServeTestAuthorize(t, ctx, dir, operator, change, 3)
			confirmationRevoked = true
			writeServeTestFile(t, "/tmp/inventory-console-confirm-revoked", []byte("revoked\n"))
		}
		if ready, _ := os.ReadFile("/tmp/console-done"); string(ready) == "verified\n" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("inventory browser workflow did not finish")
		case <-ticker.C:
		}
	}
	if !revoked || !confirmationRevoked {
		t.Fatal("browser did not exercise actual permission revocation")
	}
	if bindingConsoleFixture() {
		t.Log("real binding browser completed preview/submit, independent roles, original-key retry after actual ACK loss and authorization revocation; signed synthetic inputs, no native routing modification")
		return
	}
	// Consent must not rewrite the original node-reported observation. The
	// independent point-read grant still works after enumeration is revoked.
	for _, scope := range scopes {
		query := url.Values{"tenantId": {scope.TenantID}, "nodeId": {scope.NodeID}, "namespaceId": {scope.NamespaceID}, "ingressPointId": {"access-point/α"}, "sourceKind": {v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK.String()}, "sourceKey": {"kernel"}, "pageSize": {"128"}}
		code, raw := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/inventory/observation?"+query.Encode(), nil, false)
		var observed v1.GetInventoryObservationResponse
		original := proofs[scope.TenantID]
		if code != 200 || protojson.Unmarshal(raw, &observed) != nil || observed.Observation.GetObservationSha256() != serveTestDigest([]byte(testJSON(t, original))) || observed.Observation.GetSnapshotHash() != original.Observation.SnapshotHash {
			t.Fatal("browser confirmation or revocation changed the immutable observation")
		}
	}
	// Read the second tenant via the actual independent query after revocation.
	q := &v1.ListInventoryRequest{TenantId: scopes[1].TenantID, Kind: v1.InventoryCatalogKind_INVENTORY_CATALOG_KIND_INTERFACES, NodeId: scopes[1].NodeID, PageSize: 128}
	page := readInventoryCatalogHTTP(t, ctx, second, q, 200)
	confirmed := 0
	for _, item := range page.Items {
		if row := item.GetObservedInterface(); row.GetIdentityResolution().GetState() == v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_CONFIRMED {
			confirmed++
			if row.IdentityResolution.Confirmation.Revision != 1 || row.IdentityResolution.Confirmation.ActorId != actor {
				t.Fatal("browser did not persist exact actor/revision")
			}
		}
	}
	if confirmed != 1 {
		t.Fatalf("confirmed %d interfaces want one", confirmed)
	}
	t.Log("real browser + two serve + Ory/PostgreSQL/dual etcd: two independently named scopes, role point isolation, interface pages, exact identity confirmation after real ACK loss, stale/unknown separation, offline refresh and actual grant revocation; observations are signed synthetic fixtures, no native routing changes")
}
