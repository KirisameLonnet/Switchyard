//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/domain"
)

const inventoryObservationServeMode = "serve-inventory-observation"
const inventoryOpenWrtServeMode = "serve-inventory-openwrt"
const inventoryOPNsenseServeMode = "serve-inventory-opnsense"

func nativeInventoryServeMode(mode string) bool {
	return mode == inventoryObservationServeMode || mode == inventoryOpenWrtServeMode || mode == inventoryOPNsenseServeMode
}

var inventoryNativeScope = domain.NodeRecoveryScope{TenantID: "tenant-a", NodeID: "native-node", NamespaceID: "native-netns"}

func serveTestNativeInventory(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, authority, intent *clientv3.Client,
	first, second *http.Client, serverPEM []byte, machines serveTestMachineCertificates, initial map[string]grantadmin.Change, actor string, key ed25519.PrivateKey,
) {
	t.Helper()
	openWrt := os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == inventoryOpenWrtServeMode
	opnsense := os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == inventoryOPNsenseServeMode
	virtual := openWrt || opnsense
	kind := v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK
	var native agent.LinuxInventoryCollector
	if openWrt {
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPENWRT_NETIFD
		// The guest binds these explicit placeholders to its own namespace,
		// including after a physical OS reboot; the signed logical scope stays fixed.
		native = agent.LinuxInventoryCollector{NamespaceDevice: 1, NamespaceInode: 1}
	} else if opnsense {
		kind = v1.InventorySourceKind_INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD
	} else if readAuthorizeInput("/tmp/inventory-native-input.json", &native, 4096) != nil || native.NamespaceDevice == 0 || native.NamespaceInode == 0 {
		t.Fatal("missing native namespace")
	}
	collectorJSON := json.RawMessage(testJSON(t, native))
	if opnsense {
		collectorJSON = json.RawMessage(`{"expectedJailId":0}`)
	}
	change := initial[inventoryNativeScope.TenantID]
	change.OperationID, change.ExpectedRevision = "inventory-native-grants", 1
	machine := "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0])
	for _, principal := range []string{actor, machine} {
		change.Read = append(change.Read, policy.Grant{Actor: principal, Resource: inventoryNativeScope.NodeID, Operation: domain.AuthOperationInventoryObservationRead})
		for _, query := range inventoryCatalogTestQueries() {
			change.Read = append(change.Read, policy.Grant{Actor: principal, Resource: query.AuthorizationResource(), Operation: query.Operation()})
		}
	}
	runServeTestAuthorize(t, ctx, dir, operator, change, 2)
	catalogInputs := registerInventoryCatalogTestInputs(t, ctx, dir, config)
	fixture := "/tmp/inventory-node-fixture"
	if err := os.Mkdir(fixture, 0700); err != nil {
		t.Fatal(err)
	}
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+base64.RawURLEncoding.EncodeToString([]byte(config.Recovery.Epoch)))
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head")
	nodeClient := func(label string, source serveETCD) serveETCD {
		for _, suffix := range []string{"-node.pem", "-node-key.pem"} {
			raw, err := os.ReadFile(filepath.Join(dir, label+suffix))
			if err != nil {
				t.Fatal(err)
			}
			writeServeTestFile(t, filepath.Join(fixture, label+suffix), raw)
		}
		source.CertFile = filepath.Join(fixture, label+"-node.pem")
		source.KeyFile = filepath.Join(fixture, label+"-node-key.pem")
		if virtual {
			endpoint, err := url.Parse(source.Endpoints[0])
			if err != nil {
				t.Fatal(err)
			}
			endpoint.Host = net.JoinHostPort("10.0.2.2", endpoint.Port())
			source.Endpoints = []string{endpoint.String()}
		}
		return source
	}
	nodeAuthority := blockAuthorityConfig{Intent: nodeClient("intent", config.ETCD), Recovery: config.Recovery}
	nodeAuthority.Recovery.ETCD = nodeClient("recovery", config.Recovery.ETCD)
	certFile, keyFile := filepath.Join(fixture, "machine.pem"), filepath.Join(fixture, "machine-key.pem")
	der, err := x509.MarshalPKCS8PrivateKey(machines.authorized.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	writeServeTestFile(t, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: machines.authorized.Certificate[0]}))
	writeServeTestFile(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	clear(der)
	writeServeTestFile(t, filepath.Join(fixture, "inventory.seed"), key.Seed())
	provisioner := filepath.Join(dir, "inventory-provisioner.json")
	writeServeTestJSON(t, provisioner, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	for _, point := range []string{"a", "b"} {
		receiver := nodeReceiptEndpoint{Address: inventoryFirstGRPC, CAPEM: string(serverPEM), CertFile: certFile, KeyFile: keyFile}
		journal := "/tmp/inventory-journal"
		if virtual {
			_, port, _ := net.SplitHostPort(inventoryFirstGRPC)
			if point == "b" {
				_, port, _ = net.SplitHostPort(inventorySecondGRPC)
			}
			receiver.Address, receiver.ServerName = net.JoinHostPort("10.0.2.2", port), "127.0.0.1"
			journal = "/etc/switchyard/inventory-journal"
		}
		writeServeTestJSON(t, filepath.Join(fixture, point+".json"), nodeInventoryConfig{Authority: nodeAuthority,
			Scope: domain.InventoryObservationScope{NodeRecoveryScope: inventoryNativeScope, IngressPointID: "point-" + point}, SourceKey: "native",
			Receiver: receiver, JournalDirectory: journal, Collector: collectorJSON})
		// Explicit point-local roles must survive discovery without changes.
		registration := etcd.IngressSubjectRegistration{TenantID: inventoryNativeScope.TenantID, NodeID: inventoryNativeScope.NodeID, IngressPointID: "point-" + point, SubjectID: "role-" + point}
		file := filepath.Join(dir, "inventory-role-"+point+".json")
		writeServeTestJSON(t, file, registration)
		if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "register-ingress-subject", "--config", provisioner, "--subject", file).CombinedOutput(); err != nil {
			t.Fatalf("register point-local role: %v %s", err, out)
		}
	}
	rolePrefix := config.ETCD.Root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(inventoryNativeScope.TenantID)) + "/inventory/ingress-subjects/"
	before, err := intent.Get(ctx, rolePrefix, clientv3.WithPrefix())
	if err != nil {
		t.Fatal(err)
	}
	query := url.Values{"tenantId": {inventoryNativeScope.TenantID}, "nodeId": {inventoryNativeScope.NodeID}, "namespaceId": {inventoryNativeScope.NamespaceID}, "ingressPointId": {"point-a"},
		"sourceKind": {kind.String()}, "sourceKey": {"native"}, "pageSize": {"1"}}
	read := func(client *http.Client, values url.Values, want int) *v1.GetInventoryObservationResponse {
		t.Helper()
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/inventory/observation?"+values.Encode(), nil, false)
		if code != want {
			t.Fatalf("inventory HTTPS status: got %d want %d: %s", code, want, body)
		}
		if code != 200 {
			return nil
		}
		var response v1.GetInventoryObservationResponse
		if err := protojson.Unmarshal(body, &response); err != nil {
			t.Fatal(err)
		}
		return &response
	}
	for _, client := range []*http.Client{first, second} {
		if got := read(client, query, 200); got.Freshness != v1.InventoryFreshness_INVENTORY_FRESHNESS_UNKNOWN || got.Observation != nil {
			t.Fatal("unobserved source is not unknown")
		}
	}
	writeServeTestFile(t, "/tmp/inventory-native-ready", []byte("ready"))
	signer := domain.NodeRecoverySigner{Scope: inventoryNativeScope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	var initialProof, lastProof domain.SignedInventoryObservation
	var firstID, rebuiltID string
	phases := []string{"initial", "renamed", "deleted", "recreated", "other-point"}
	if virtual {
		phases = append(phases, "rebooted")
	}
	catalogProofs := map[string]domain.SignedInventoryObservation{}
	previousCatalogToken := ""
	var confirmedInterface domain.InventoryInterfaceReference
	var browserConfirmation, machineConfirmation *v1.ConfirmInterfaceIdentityRequest
	for _, phase := range phases {
		path := "/tmp/inventory-" + phase + ".json"
		for {
			if _, err := os.Stat("/tmp/inventory-" + phase + ".ready"); err == nil {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(25 * time.Millisecond):
			}
		}
		var proof domain.SignedInventoryObservation
		if readAuthorizeInput(path, &proof, agent.InventoryEnvelopeStorageLimit) != nil || proof.Verify(config.Recovery.AuthorityID, signer) != nil {
			t.Fatal("native CLI did not emit a verifiable observation")
		}
		if phase == "other-point" {
			query.Set("ingressPointId", "point-b")
		} else {
			query.Set("ingressPointId", "point-a")
			lastProof = proof
		}
		catalogProofs[proof.Observation.Scope.IngressPointID] = proof
		if phase == "renamed" {
			for _, client := range []*http.Client{first, second} {
				request := inventoryCatalogTestRequest(domain.InventoryCatalogInterfaces)
				request.PageToken = previousCatalogToken
				readInventoryCatalogHTTP(t, ctx, client, request, http.StatusConflict)
			}
		}
		previousCatalogToken = assertNativeInventoryCatalog(t, ctx, first, second, catalogProofs, proof.Observation.BootID)
		for _, client := range []*http.Client{first, second} {
			query.Del("pageToken")
			var items []*v1.NativeInventoryInterface
			for {
				page := read(client, query, 200)
				if page.Freshness != v1.InventoryFreshness_INVENTORY_FRESHNESS_FRESH || page.Observation.SnapshotHash != proof.Observation.SnapshotHash || page.Observation.ObservedAt != proof.Observation.ObservedAt ||
					page.Observation.Visibility != v1.InventoryVisibility_INVENTORY_VISIBILITY_UNKNOWN || page.Observation.NativeVersion != proof.Observation.Snapshot.NativeVersion || proof.Observation.Snapshot.NativeVersion == "" {
					t.Fatal("replica did not expose original native observation")
				}
				items = append(items, page.Interfaces...)
				if page.NextPageToken == "" {
					break
				}
				query.Set("pageToken", page.NextPageToken)
			}
			if len(items) != len(proof.Observation.Snapshot.Interfaces) {
				t.Fatal("paged inventory lost interfaces")
			}
			for i, item := range items {
				want := proof.Observation.Snapshot.Interfaces[i]
				if item.InterfaceId != want.InterfaceID || item.NativeName != want.NativeName || item.NativeDescription != want.NativeDescription || item.Identity != v1.InventoryInterfaceIdentity_INVENTORY_INTERFACE_IDENTITY_UNCERTAIN ||
					item.ManagementState != v1.ManagementState_MANAGEMENT_STATE_UNMANAGED || item.NativeConfigId != want.NativeConfigID || item.Mtu != want.MTU ||
					!slices.Equal(item.AddressFamilies, want.AddressFamilies) || item.Link.String() != "INVENTORY_LINK_STATE_"+strings.ToUpper(string(want.Link)) {
					t.Fatal("native metadata or uncertainty was changed")
				}
			}
		}
		var found *domain.InventoryInterface
		for i := range proof.Observation.Snapshot.Interfaces {
			item := &proof.Observation.Snapshot.Interfaces[i]
			if item.NativeName == "inventory0" || item.NativeName == "renamed0" || virtual && (item.NativeName == "swy_inventory" || opnsense && item.NativeName == "swy_renamed") {
				found = item
			}
		}
		switch phase {
		case "initial":
			if found == nil || found.NativeDescription != "Original native description" || len(found.AddressFamilies) != 2 {
				t.Fatal("real dual-stack interface missing")
			}
			firstID = found.InterfaceID
			initialProof = proof
			confirmedInterface = confirmNativeInventoryInterface(t, ctx, dir, provisioner, proof, found.InterfaceID)
			for _, client := range []*http.Client{first, second} {
				request := inventoryCatalogTestRequest(domain.InventoryCatalogInterfaces)
				request.PageToken = previousCatalogToken
				readInventoryCatalogHTTP(t, ctx, client, request, http.StatusConflict)
			}
			previousCatalogToken = assertInventoryIdentityPage(t, ctx, first, second, confirmedInterface, v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_CONFIRMED, true)
			assertConfirmedIdentityGRPC(t, ctx, serverPEM, machines.authorized, confirmedInterface)
			browserConfirmation = nativeConfirmationAPIRequest(proof, found.InterfaceID)
			for _, client := range []*http.Client{first, second} {
				confirmInventoryHTTP(t, ctx, client, browserConfirmation, http.StatusForbidden, true)
			}
			change.OperationID, change.ExpectedRevision = "grant-native-confirmation", 2
			change.Commit = append([]commitpolicy.Grant{}, initial[inventoryNativeScope.TenantID].Commit...)
			for _, principal := range []string{actor, machine} {
				change.Commit = append(change.Commit, commitpolicy.Grant{Actor: principal, Resource: inventoryNativeScope.NodeID, Operation: domain.AuthOperationInventoryConfirm})
			}
			runServeTestAuthorize(t, ctx, dir, operator, change, 3)
			machineConfirmation = assertGrantedNativeConfirmationAPI(t, ctx, first, second, browserConfirmation, actor, serverPEM, machines)
		case "renamed":
			configurationID := "network/swy_inventory"
			if opnsense {
				configurationID = "interfaces/opt7"
			}
			if found == nil || found.InterfaceID != firstID || !virtual && found.NativeName != "renamed0" || virtual && (found.NativeConfigID != configurationID || found.MTU != 1450 || found.NativeDescription != "Renamed native description") {
				t.Fatal("kernel rename lost assigned identity")
			}
			assertInventoryIdentityPage(t, ctx, first, second, confirmedInterface, v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_CONFIRMED, true)
		case "deleted":
			if found != nil {
				t.Fatal("complete native deletion retained interface")
			}
			inspectNativeInventoryIdentity(t, ctx, dir, provisioner, confirmedInterface, domain.InventoryIdentityMissing)
		case "recreated":
			if found == nil || found.InterfaceID == firstID || found.NativeDescription != "Rebuilt native description" {
				t.Fatal("same-name reconstruction inherited identity")
			}
			rebuiltID = found.InterfaceID
			ref := domain.InventoryInterfaceReference{Scope: proof.Observation.Scope, Source: proof.Observation.Source, InterfaceID: found.InterfaceID}
			assertInventoryIdentityPage(t, ctx, first, second, ref, v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION, true)
		case "other-point":
			if proof.Observation.Scope.IngressPointID != "point-b" || proof.Observation.Sequence != 1 {
				t.Fatal("points shared sequence or scope")
			}
			if virtual && (found == nil || found.InterfaceID != rebuiltID) {
				t.Fatal("same native logical interface lost its node-local mapping at another point")
			}
			ref := domain.InventoryInterfaceReference{Scope: proof.Observation.Scope, Source: proof.Observation.Source, InterfaceID: found.InterfaceID}
			assertInventoryIdentityPage(t, ctx, first, second, ref, v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION, true)
		case "rebooted":
			if proof.Observation.BootID == initialProof.Observation.BootID || proof.Observation.PreviousBootID != initialProof.Observation.BootID || proof.Observation.Sequence != 1 ||
				found == nil || found.InterfaceID == rebuiltID || found.Identity != domain.InventoryInterfaceUncertain {
				t.Fatal("actual native reboot reused an old boot, sequence or unproven interface continuity")
			}
			ref := domain.InventoryInterfaceReference{Scope: proof.Observation.Scope, Source: proof.Observation.Source, InterfaceID: found.InterfaceID}
			assertInventoryIdentityPage(t, ctx, first, second, ref, v1.InventoryIdentityState_INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION, true)
		}
		query.Del("pageToken")
		writeServeTestFile(t, "/tmp/inventory-checked-"+phase, []byte("checked"))
	}
	query.Set("ingressPointId", "point-a")
	for _, client := range []*http.Client{first, second} {
		query.Set("tenantId", "tenant-b")
		read(client, query, http.StatusForbidden)
		query.Set("tenantId", inventoryNativeScope.TenantID)
		query.Set("nodeId", "foreign-node")
		read(client, query, http.StatusForbidden)
		query.Set("nodeId", inventoryNativeScope.NodeID)
	}
	connect := func(address string, certificate tls.Certificate) (v1.NodeInventoryServiceClient, v1.InventoryServiceClient) {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(serverPEM)
		connection, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{certificate}})))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connection.Close() })
		return v1.NewNodeInventoryServiceClient(connection), v1.NewInventoryServiceClient(connection)
	}
	node, machineRead := connect(inventorySecondGRPC, machines.authorized)
	for _, address := range []string{inventoryFirstGRPC, inventorySecondGRPC} {
		_, reader := connect(address, machines.authorized)
		response, err := reader.GetInventoryObservation(ctx, &v1.GetInventoryObservationRequest{TenantId: inventoryNativeScope.TenantID, NodeId: inventoryNativeScope.NodeID,
			NamespaceId: inventoryNativeScope.NamespaceID, IngressPointId: "point-a", SourceKind: kind, SourceKey: "native", PageSize: 1})
		if err != nil || response.GetObservation().GetSnapshotHash() != lastProof.Observation.SnapshotHash || len(response.GetInterfaces()) != 1 {
			t.Fatalf("native mTLS read through %s: %+v %v", address, response, err)
		}
		assertInventoryCatalogTransports(t, ctx, first, reader)
	}
	assertInventoryCatalogInputGeneration(t, ctx, dir, config, first, second, catalogInputs)
	record := func(client v1.NodeInventoryServiceClient, proof domain.SignedInventoryObservation, want codes.Code) {
		raw, _ := json.Marshal(proof)
		_, err := client.RecordInventoryObservation(ctx, &v1.RecordInventoryObservationRequest{SignedObservation: raw})
		if status.Code(err) != want {
			t.Fatalf("node observation status: got %v want %v", err, want)
		}
	}
	record(node, lastProof, codes.OK)
	record(node, initialProof, codes.FailedPrecondition)
	other, _ := connect(inventoryFirstGRPC, machines.unassigned)
	record(other, lastProof, codes.PermissionDenied)
	wrongScope := lastProof
	wrongScope.Observation.Scope.NodeID = "other-node"
	record(node, wrongScope, codes.PermissionDenied)
	badSignature := lastProof
	badSignature.Observation.Sequence++
	record(node, badSignature, codes.FailedPrecondition)
	// Signed control fixtures cover protocol transitions; the positive samples
	// above come from real netlink/sysfs, not an invented OS reboot.
	if !virtual {
		bootFixture := lastProof.Observation
		bootFixture.BootID = uuid.NewString()
		bootFixture.PreviousBootID = lastProof.Observation.BootID
		bootFixture.Sequence = 1
		bootFixture.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
		newBoot, err := domain.SignInventoryObservation(bootFixture, key)
		if err != nil {
			t.Fatal(err)
		}
		record(node, newBoot, codes.OK)
		record(node, lastProof, codes.FailedPrecondition)
	}
	query.Set("ingressPointId", "point-b")
	for _, client := range []*http.Client{first, second} {
		if read(client, query, 200).Freshness != v1.InventoryFreshness_INVENTORY_FRESHNESS_STALE {
			t.Fatal("retired node boot remained fresh at another point")
		}
	}
	query.Set("ingressPointId", "point-a")
	page := read(first, query, 200)
	query.Set("pageToken", page.NextPageToken)
	change.OperationID, change.ExpectedRevision = "inventory-native-revoke", 3
	change.Read = initial[inventoryNativeScope.TenantID].Read
	change.Commit = initial[inventoryNativeScope.TenantID].Commit
	runServeTestAuthorize(t, ctx, dir, operator, change, 4)
	for _, client := range []*http.Client{first, second} {
		read(client, query, 403)
		confirmInventoryHTTP(t, ctx, client, browserConfirmation, http.StatusForbidden, true)
		for _, catalog := range inventoryCatalogTestQueries() {
			readInventoryCatalogHTTP(t, ctx, client, inventoryCatalogTestRequest(catalog.Kind), http.StatusForbidden)
		}
	}
	for _, catalog := range inventoryCatalogTestQueries() {
		if _, err := machineRead.ListInventory(ctx, inventoryCatalogTestRequest(catalog.Kind)); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("catalogue mTLS read survived revocation: %v", err)
		}
	}
	if _, err := machineRead.ConfirmInterfaceIdentity(ctx, machineConfirmation); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("mTLS confirmation retry survived revocation: %v", err)
	}
	if _, err := machineRead.GetInventoryObservation(ctx, &v1.GetInventoryObservationRequest{TenantId: inventoryNativeScope.TenantID, NodeId: inventoryNativeScope.NodeID, NamespaceId: inventoryNativeScope.NamespaceID,
		IngressPointId: "point-a", SourceKind: kind, SourceKey: "native"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("mTLS read survived revocation: %v", err)
	}
	after, err := intent.Get(ctx, rolePrefix, clientv3.WithPrefix())
	if err != nil || len(after.Kvs) != len(before.Kvs) {
		t.Fatal("discovery changed point-local roles")
	}
	for i, row := range before.Kvs {
		if !bytes.Equal(row.Key, after.Kvs[i].Key) || !bytes.Equal(row.Value, after.Kvs[i].Value) || row.ModRevision != after.Kvs[i].ModRevision {
			t.Fatal("discovery inherited or modified a role")
		}
	}
	if virtual {
		t.Logf("actual %s collection reached both formal mTLS replicas; paginated HTTPS and gRPC preserved native data and source version, native device replacement retained assigned ID, observed deletion/recreation got a new ID, physical VM reboot advanced the real boot and sequence without inheriting unproven identity", kind.String())
	} else {
		t.Log("real Linux CLI collection, mTLS signed ingestion, durable process restarts, rename/delete/same-name recreation and exact paginated HTTPS reads passed on both serve replicas; point-local roles were unchanged")
	}
	t.Log("cross-scope/unassigned node reports, signature changes, old sequence and retired boot were rejected; current-boot freshness and read revocation applied across both replicas")
	t.Log("authorized node/interface/point-role/frozen-egress catalogues reached both HTTPS and mTLS gRPC replicas; pages retained original native scope and data, changed observations or input generations invalidated cursors, and each category lost access on revocation; frozen candidates were not treated as live reachability or confirmed interface identity")
	t.Log("operator confirmation pinned an actual signed interface, replayed its original receipt and invalidated old catalogue pages; both HTTPS and mTLS gRPC replicas exposed separate confirmed consent while retaining raw uncertain/unmanaged identity; actual rename retained consent, deletion made it missing, and same-name reconstruction or another point required fresh explicit confirmation")
	t.Log("separate v2 confirmation grants were published through the real authorization command; legacy read/commit rights could not confirm, browser and mTLS machine actions recorded their authenticated actors and replayed original receipts across replicas, foreign scopes and old baselines were denied, and revocation blocked historical confirmation retries")
}
