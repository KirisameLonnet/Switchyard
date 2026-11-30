//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/v3rpc/rpctypes"
	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/agent"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/platform/linuxnft"
)

func serveTestNativeRoleBinding(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, authority, intent *clientv3.Client,
	first, second *http.Client, serverPEM []byte, machines serveTestMachineCertificates, initial map[string]grantadmin.Change, actor string, key ed25519.PrivateKey,
) {
	t.Helper()
	var native struct {
		Device     uint64 `json:"namespaceDevice"`
		Inode      uint64 `json:"namespaceInode"`
		NFTVersion string `json:"nftVersion"`
		BaseDigest string `json:"baseDigest"`
		LeaseID    string `json:"leaseId"`
	}
	if err := readAuthorizeInput("/tmp/binding-native-input.json", &native, 4096); err != nil || native.Device == 0 || native.Inode == 0 {
		t.Fatalf("actual binding namespace metadata: %v", err)
	}
	subjects := roleBindingServeSubjects()
	resource := domain.RoleBindingResourceID(subjects[0])
	if native.LeaseID != resource {
		t.Fatal("native lease did not identify the complete access scope")
	}
	call := func(path string, message proto.Message, target proto.Message) {
		t.Helper()
		raw, err := protojson.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		code, body := serveTestRequest(t, ctx, first, http.MethodPost, path, raw, true)
		if code != 200 || protojson.Unmarshal(body, target) != nil {
			t.Fatalf("native binding %s HTTP %d: %s", path, code, body)
		}
	}
	change := initial[inventoryNativeScope.TenantID]
	change.OperationID, change.ExpectedRevision = "binding-native-grants", 1
	for _, subject := range subjects {
		id := domain.RoleBindingResourceID(subject)
		change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: id, Operation: controller.CommitIntentOperation})
		for _, operation := range []string{controller.IntentReadOperation, controller.WorkReadOperation} {
			change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: id, Operation: operation})
		}
	}
	change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: inventoryNativeScope.NodeID, Operation: domain.AuthOperationInventoryConfirm})
	change.Read = append(change.Read, policy.Grant{Actor: actor, Resource: inventoryNativeScope.NodeID, Operation: domain.AuthOperationInventoryObservationRead})
	runServeTestAuthorize(t, ctx, dir, operator, change, 2)
	fixture := "/tmp/binding-native-fixture"
	if err := os.Mkdir(fixture, 0700); err != nil {
		t.Fatal(err)
	}
	b64 := func(v string) string { return base64.RawURLEncoding.EncodeToString([]byte(v)) }
	tenant := config.ETCD.Root + "/tenants/" + b64(inventoryNativeScope.TenantID)
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+b64(config.Recovery.Epoch))
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head")
	grantPrefix := func(prefix string) {
		t.Helper()
		if _, err := intent.RoleGrantPermission(ctx, "fixture-node", prefix, clientv3.GetPrefixRangeEnd(prefix), clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	grantPrefix(tenant + "/nodes/" + b64(inventoryNativeScope.NodeID) + "/namespaces/" + b64(inventoryNativeScope.NamespaceID) + "/")
	for _, subject := range subjects {
		grantPrefix(tenant + "/resources/" + b64(domain.RoleBindingResourceID(subject)) + "/")
		grantPrefix(tenant + "/inventory/ingress-subjects/" + b64(subject.SubjectID) + "/")
	}
	nodeClient := func(label string, source serveETCD) serveETCD {
		t.Helper()
		for _, suffix := range []string{"-node.pem", "-node-key.pem"} {
			raw, err := os.ReadFile(filepath.Join(dir, label+suffix))
			if err != nil {
				t.Fatal(err)
			}
			writeServeTestFile(t, filepath.Join(fixture, label+suffix), raw)
		}
		source.CertFile, source.KeyFile = filepath.Join(fixture, label+"-node.pem"), filepath.Join(fixture, label+"-node-key.pem")
		return source
	}
	nodeAuthority := blockAuthorityConfig{Intent: nodeClient("intent", config.ETCD), Recovery: config.Recovery}
	nodeAuthority.Recovery.ETCD = nodeClient("recovery", config.Recovery.ETCD)
	reader, nodeIntent, closeReader, err := openActiveNodeAuthority(ctx, nodeAuthority)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()
	_ = reader
	if _, err := nodeIntent.Get(ctx, tenant+"/resources/"+b64(resource)+"/current"); err != nil {
		t.Fatalf("node could not read its own empty scope: %v", err)
	}
	if _, err := nodeIntent.Put(ctx, tenant+"/resources/"+b64(resource)+"/current", "forbidden"); !errors.Is(err, rpctypes.ErrPermissionDenied) {
		t.Fatalf("read-only node gained intent write authority: %v", err)
	}
	if _, err := nodeIntent.Get(ctx, config.ETCD.Root+"/tenants/"+b64("tenant-b")+"/auth/fence"); !errors.Is(err, rpctypes.ErrPermissionDenied) {
		t.Fatalf("native reader crossed tenant scope: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(machines.authorized.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(fixture, "node.pem"), filepath.Join(fixture, "node-key.pem")
	writeServeTestFile(t, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: machines.authorized.Certificate[0]}))
	writeServeTestFile(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	clear(der)
	seedFile := filepath.Join(fixture, "node.seed")
	writeServeTestFile(t, seedFile, key.Seed())
	provisioner := filepath.Join(dir, "binding-native-operator.json")
	writeServeTestJSON(t, provisioner, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	register := func(command, flagName string, value any) {
		t.Helper()
		file := filepath.Join(dir, command+"-native.json")
		writeServeTestJSON(t, file, value)
		if out, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", provisioner, flagName, file).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", command, err, out)
		}
	}
	for index, subject := range subjects {
		alias := "same-two-interface-client"
		register("register-ingress-subject", "--subject", etcd.IngressSubjectRegistration{TenantID: subject.TenantID, NodeID: subject.NodeID, IngressPointID: subject.IngressPointID, SubjectID: subject.SubjectID, Alias: &alias})
		writeServeTestJSON(t, filepath.Join(fixture, []string{"a.json", "b.json"}[index]), nodeInventoryConfig{Authority: nodeAuthority,
			Scope: domain.InventoryObservationScope{NodeRecoveryScope: inventoryNativeScope, IngressPointID: subject.IngressPointID}, SourceKey: "native",
			Receiver: nodeReceiptEndpoint{Address: inventoryFirstGRPC, CAPEM: string(serverPEM), CertFile: certFile, KeyFile: keyFile}, JournalDirectory: "/tmp/inventory-journal",
			Collector: json.RawMessage(testJSON(t, agent.LinuxInventoryCollector{NamespaceDevice: native.Device, NamespaceInode: native.Inode}))})
	}
	marker := func(name string) { t.Helper(); writeServeTestFile(t, "/tmp/binding-native-"+name, []byte("ready\n")) }
	wait := func(name string) {
		t.Helper()
		waitServeTestWithin(t, ctx, nil, 45*time.Second, "actual native phase "+name, func() bool { _, err := os.Stat("/tmp/binding-native-" + name); return err == nil })
	}
	marker("collect")
	wait("collected")
	var reference domain.InventoryInterfaceReference
	for index, subject := range subjects {
		var proof domain.SignedInventoryObservation
		if err := readAuthorizeInput("/tmp/binding-inventory-"+[]string{"a", "b"}[index]+".json", &proof, 1<<20); err != nil {
			t.Fatal(err)
		}
		signer := domain.NodeRecoverySigner{Scope: inventoryNativeScope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		if proof.Verify(config.Recovery.AuthorityID, signer) != nil || proof.Observation.Scope.IngressPointID != subject.IngressPointID || proof.Observation.Snapshot.NativeVersion == "" {
			t.Fatal("native collection did not bind the actual node/source version")
		}
		wanted := []string{"bind_in", "bind_other"}[index]
		id := ""
		for _, item := range proof.Observation.Snapshot.Interfaces {
			if item.NativeName == wanted {
				id = item.InterfaceID
			}
		}
		if id == "" {
			t.Fatalf("actual source did not discover %s", wanted)
		}
		query := url.Values{"tenantId": {subject.TenantID}, "nodeId": {subject.NodeID}, "namespaceId": {inventoryNativeScope.NamespaceID}, "ingressPointId": {subject.IngressPointID}, "sourceKind": {"INVENTORY_SOURCE_KIND_LINUX_NETLINK"}, "sourceKey": {"native"}, "pageSize": {"16"}}
		code, body := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/inventory/observation?"+query.Encode(), nil, false)
		var found v1.GetInventoryObservationResponse
		if code != 200 || protojson.Unmarshal(body, &found) != nil || found.GetObservation().GetObservationSha256() != serveTestDigest([]byte(testJSON(t, proof))) {
			t.Fatalf("actual source publication HTTP %d: %s", code, body)
		}
		var confirmed v1.ConfirmInterfaceIdentityResponse
		call("/v1/inventory/interface:confirm", &v1.ConfirmInterfaceIdentityRequest{TenantId: subject.TenantID, NodeId: subject.NodeID, NamespaceId: inventoryNativeScope.NamespaceID, IngressPointId: subject.IngressPointID,
			SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: "native", InterfaceId: id, OperationId: "native-confirm-" + subject.SubjectID, ObservationSha256: found.Observation.ObservationSha256}, &confirmed)
		if index == 0 {
			reference = domain.InventoryInterfaceReference{Scope: proof.Observation.Scope, Source: proof.Observation.Source, InterfaceID: id}
		}
	}
	policyRaw := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`)
	var policyCommit v1.SubmitIntentResponse
	call("/v1/intent:submit", &v1.SubmitIntentRequest{TenantId: subjects[0].TenantID, ResourceId: "policy", RequestId: "native-policy", IdempotencyKey: "native-policy", IntentJson: policyRaw, Precondition: &v1.SubmitIntentRequest_CreateIfAbsent{CreateIfAbsent: true}}, &policyCommit)
	inputs := serveBindingInputs(t, subjects[0], reference, "bind_in", "binding_a", 1)
	var capabilities map[string]any
	if json.Unmarshal(inputs.Capabilities.Content, &capabilities) != nil {
		t.Fatal("capability encoding")
	}
	cap := capabilities["nodes"].([]any)[0].(map[string]any)
	cap["table"], cap["nftVersion"], cap["baseDigest"] = "binding_fixture", strings.TrimPrefix(native.NFTVersion, "v"), native.BaseDigest
	setCapabilities := func() {
		raw := []byte(testJSON(t, capabilities))
		inputs.Capabilities.Content = raw
		inputs.Capabilities.Digest = serveTestDigest(raw)
	}
	setCapabilities()
	register("register-compilation-inputs", "--inputs", inputs)
	writeServeTestJSON(t, filepath.Join(fixture, "watch.json"), nodeBindingWatchConfig{Authority: nodeAuthority, ResourceID: resource, SigningKey: seedFile,
		Receipt: nodeReceiptEndpoint{Address: roleBindingFirstWorkGRPC, CAPEM: string(serverPEM), CertFile: certFile, KeyFile: keyFile}, NFTPath: "/tmp/native-toolkit/nft", JournalDir: "/tmp/binding-journal",
		Lease: linuxnft.BlockLease{TenantID: inventoryNativeScope.TenantID, NodeID: inventoryNativeScope.NodeID, Namespace: inventoryNativeScope.NamespaceID, Device: native.Device, Inode: native.Inode, LeaseID: resource, Table: "binding_fixture", Chain: "binding_a", HookChain: "forward", Priority: 0}})
	marker("watch-ready")
	wait("watching")
	managed := true
	configuration := &v1.RoleBindingConfig{SchemaVersion: domain.RoleBindingIntentVersion, Managed: &managed, Policy: &v1.RoleBindingPolicy{ResourceId: "policy", Revision: 1, Digest: serveTestDigest(policyRaw)},
		Management: &v1.RoleBindingManagement{Interface: &v1.RoleBindingInterface{NamespaceId: inventoryNativeScope.NamespaceID, SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: "native", InterfaceId: reference.InterfaceID}, ConfirmationRevision: 1, Visibility: v1.RoleBindingVisibility_ROLE_BINDING_VISIBILITY_AGGREGATE,
			InternetDestinations: []string{"198.51.100.0/24", "2001:db8:2::/64"}, InternalDestinations: []string{"198.51.100.10/32", "198.51.100.30/32", "2001:db8:2::10/128", "2001:db8:2::30/128"}, ManagementDestinations: []string{"198.51.100.20/32", "2001:db8:2::20/128"}}}
	submit := func(expected uint64, binding *v1.RoleBindingConfig) v1.SubmitRoleBindingResponse {
		t.Helper()
		preview := &v1.PreviewRoleBindingRequest{TenantId: subjects[0].TenantID, NodeId: subjects[0].NodeID, IngressPointId: subjects[0].IngressPointID, SubjectId: subjects[0].SubjectID, Binding: binding}
		request := &v1.SubmitRoleBindingRequest{TenantId: preview.TenantId, NodeId: preview.NodeId, IngressPointId: preview.IngressPointId, SubjectId: preview.SubjectId, Binding: binding, RequestId: "native-binding-" + time.Now().UTC().Format("150405.000000000")}
		request.IdempotencyKey = request.RequestId
		if expected == 0 {
			preview.Precondition = &v1.PreviewRoleBindingRequest_CreateIfAbsent{CreateIfAbsent: true}
			request.Precondition = &v1.SubmitRoleBindingRequest_CreateIfAbsent{CreateIfAbsent: true}
		} else {
			preview.Precondition = &v1.PreviewRoleBindingRequest_ExpectedRevision{ExpectedRevision: expected}
			request.Precondition = &v1.SubmitRoleBindingRequest_ExpectedRevision{ExpectedRevision: expected}
		}
		var plan v1.PreviewRoleBindingResponse
		call("/v1/role-binding:preview", preview, &plan)
		request.PlanHash = plan.PlanHash
		var result v1.SubmitRoleBindingResponse
		call("/v1/role-binding:submit", request, &result)
		for _, key := range []string{tenant + "/work/" + b64(result.WorkId), tenant + "/work/" + b64(result.WorkId) + "-release", tenant + "/audit/" + b64(result.WorkId)} {
			if _, err := intent.RoleGrantPermission(ctx, "fixture-node", key, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	readWork := func(work v1.SubmitRoleBindingResponse) *v1.RoleBindingInstallationStatus {
		t.Helper()
		query := url.Values{"tenantId": {subjects[0].TenantID}, "resourceId": {resource}, "workId": {work.WorkId}}
		code, body := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/commit-work?"+query.Encode(), nil, false)
		if code == http.StatusServiceUnavailable {
			return nil
		}
		var row v1.GetCommitWorkResponse
		if code != 200 || protojson.Unmarshal(body, &row) != nil || row.RoleBindingInstallation == nil {
			t.Fatalf("native Work HTTP %d: %s", code, body)
		}
		return row.RoleBindingInstallation
	}
	waitHealth := func(work v1.SubmitRoleBindingResponse, health v1.RoleBindingNativeHealth) *v1.RoleBindingInstallationStatus {
		t.Helper()
		var found *v1.RoleBindingInstallationStatus
		waitServeTestWithin(t, ctx, nil, 35*time.Second, "actual signed native Work status", func() bool {
			found = readWork(work)
			return found != nil && found.Phase == v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED && found.ConfirmedRevision == work.Revision && found.NativeHealth == health
		})
		return found
	}
	firstWork := submit(0, configuration)
	firstState := waitHealth(firstWork, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_FRESH)
	bindingBase := tenant + "/nodes/" + b64(inventoryNativeScope.NodeID) + "/namespaces/" + b64(inventoryNativeScope.NamespaceID) + "/role-bindings/" + b64(resource)
	confirmation, err := intent.Get(ctx, bindingBase+"/confirmed")
	if err != nil || len(confirmation.Kvs) != 1 {
		t.Fatal(err)
	}
	var original domain.SignedRoleBindingInstallation
	if json.Unmarshal(confirmation.Kvs[0].Value, &original) != nil || original.Verify(config.Recovery.AuthorityID, domain.NodeRecoverySigner{Scope: inventoryNativeScope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}) != nil || original.Digest() != firstState.ReceiptDigest {
		t.Fatal("actual node signature did not match public Work")
	}
	marker("bound")
	wait("restarted")
	replayed, err := intent.Get(ctx, bindingBase+"/confirmed")
	if err != nil || len(replayed.Kvs) != 1 || replayed.Kvs[0].ModRevision != confirmation.Kvs[0].ModRevision {
		t.Fatal("node restart rewrote the original installation confirmation")
	}
	installed, err := os.ReadFile("/tmp/binding-installed.json")
	if err != nil || serveTestDigest(installed) != original.Installation.ObservedDigest {
		t.Fatal("native chain did not match the actual signed installation")
	}
	marker("drift-ready")
	wait("drifted")
	conflicted := waitHealth(firstWork, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_CONFLICTED)
	physical, err := os.ReadFile("/tmp/binding-conflicted.json")
	if err != nil || serveTestDigest(physical) != conflicted.NativeDigest || conflicted.NativeDigest == original.Installation.ObservedDigest {
		t.Fatal("external native edit was not independently reported")
	}
	marker("conflict-seen")
	wait("restored")
	matched := waitHealth(firstWork, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_FRESH)
	if matched.NativeDigest != original.Installation.ObservedDigest {
		t.Fatal("operator restoration did not return to the exact original native state")
	}
	inputs.Generation = 2
	inputs.RoleBindingRemovalOnly = true
	cap["baseDigest"] = original.Installation.ObservedDigest
	setCapabilities()
	register("register-compilation-inputs", "--inputs", inputs)
	unmanaged := false
	secondWork := submit(1, &v1.RoleBindingConfig{SchemaVersion: domain.RoleBindingIntentVersion, Managed: &unmanaged})
	waitHealth(secondWork, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_FRESH)
	marker("cleared")
	wait("done")
	query := url.Values{"tenantId": {subjects[1].TenantID}, "nodeId": {subjects[1].NodeID}, "ingressPointId": {subjects[1].IngressPointID}, "subjectId": {subjects[1].SubjectID}}
	code, body := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/role-binding?"+query.Encode(), nil, false)
	var independent v1.GetRoleBindingResponse
	if code != 200 || protojson.Unmarshal(body, &independent) != nil || independent.Revision != 0 || independent.Binding.GetManaged() {
		t.Fatal("same client through a second access inherited a binding")
	}
	t.Log("actual Linux netlink collection and explicit interface confirmation, authenticated HTTP binding/unbinding, automatic dual-serve Work, read-only etcd node, persistent node-binding-watch and genuine signed native installation/health all completed in the same network-none dual-stack packet topology; watcher restart and external edit preserved native ownership and the independent access")
}
