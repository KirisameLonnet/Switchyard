//go:build switchyard_isolated_test

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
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
	"google.golang.org/protobuf/proto"
	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const roleBindingServeMode = "serve-role-binding"
const roleBindingNativeMode = "serve-role-binding-native"

func roleBindingMode(mode string) bool {
	return mode == roleBindingServeMode || mode == roleBindingNativeMode
}

const roleBindingFirstGRPC = "127.0.0.1:8561"
const roleBindingSecondGRPC = "127.0.0.1:8562"
const roleBindingFirstWorkGRPC = "127.0.0.1:8563"
const roleBindingSecondWorkGRPC = "127.0.0.1:8564"

func roleBindingServeSubjects() []domain.RoleBindingSubject {
	return []domain.RoleBindingSubject{{TenantID: inventoryNativeScope.TenantID, NodeID: inventoryNativeScope.NodeID, IngressPointID: "point-a", SubjectID: "role-a"}, {TenantID: inventoryNativeScope.TenantID, NodeID: inventoryNativeScope.NodeID, IngressPointID: "point-b", SubjectID: "role-b"}}
}

func roleBindingMachineConnection(t *testing.T, address string, serverPEM []byte, certificate tls.Certificate) *grpc.ClientConn {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverPEM)
	connection, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{certificate}})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

func serveBindingInputs(t *testing.T, subject domain.RoleBindingSubject, reference domain.InventoryInterfaceReference, native, chain string, generation uint64) domain.CompilationInputs {
	t.Helper()
	resource := domain.RoleBindingResourceID(subject)
	snapshot := func(kind domain.SnapshotKind, value any) domain.Snapshot {
		raw := []byte(testJSON(t, value))
		return domain.Snapshot{Kind: kind, Version: "fixture-v1", Digest: serveTestDigest(raw), Content: raw}
	}
	return domain.CompilationInputs{TenantID: subject.TenantID, ResourceID: resource, Generation: generation,
		Inventory:    snapshot(domain.SnapshotInventory, map[string]any{"schemaVersion": compiler.ScopedBlockInventorySchema, "complete": true, "scope": map[string]any{"schemaVersion": domain.LinuxBlockScopeVersion, "internetDestinations": []string{"0.0.0.0/0", "::/0"}, "internalDestinations": []string{"198.51.100.10/32", "2001:db8:2::10/128"}, "managementDestinations": []string{"198.51.100.20/32", "2001:db8:2::20/128"}}, "ingress": []any{map[string]any{"tenantId": subject.TenantID, "subjectId": subject.SubjectID, "nodeId": subject.NodeID, "namespaceId": reference.Scope.NamespaceID, "interface": native, "sources": []string{"0.0.0.0/0", "::/0"}}}}),
		Capabilities: snapshot(domain.SnapshotCapabilities, map[string]any{"schemaVersion": compiler.ScopedBlockCapabilitiesSchema, "nodes": []any{map[string]any{"nodeId": subject.NodeID, "namespaceId": reference.Scope.NamespaceID, "platform": "linux", "nftVersion": "1.1.7", "inetForward": true, "ownerTenant": subject.TenantID, "leaseId": resource, "table": "binding_fixture", "chain": chain, "baseDigest": strings.Repeat("a", 64)}}}),
		Sources:      snapshot(domain.SnapshotSources, map[string]any{"schemaVersion": "switchyard.compile-rule-sources.v1", "tenantId": subject.TenantID, "sources": []string{}}),
		RoleBinding:  &domain.RoleBindingAggregateAssignment{SchemaVersion: domain.RoleBindingAggregateAssignmentVersion, Subject: subject, Interface: reference, ConfirmationRevision: 1}}
}

func serveTestRoleBindings(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, authority, intent *clientv3.Client, first, second *http.Client, serverPEM []byte, machines serveTestMachineCertificates, initial map[string]grantadmin.Change, actor string, key ed25519.PrivateKey) {
	t.Helper()
	_ = authority
	call := func(client *http.Client, path string, message proto.Message, want int) []byte {
		t.Helper()
		body, err := protojson.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		code, raw := serveTestRequest(t, ctx, client, http.MethodPost, path, body, true)
		if code != want {
			t.Fatalf("%s status %d want %d: %s", path, code, want, raw)
		}
		return raw
	}
	get := func(client *http.Client, subject domain.RoleBindingSubject, want int) *v1.GetRoleBindingResponse {
		t.Helper()
		query := url.Values{"tenantId": {subject.TenantID}, "nodeId": {subject.NodeID}, "ingressPointId": {subject.IngressPointID}, "subjectId": {subject.SubjectID}}
		code, raw := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/role-binding?"+query.Encode(), nil, false)
		if code != want {
			t.Fatalf("binding read %d want %d: %s", code, want, raw)
		}
		if code != 200 {
			return nil
		}
		var out v1.GetRoleBindingResponse
		if protojson.Unmarshal(raw, &out) != nil {
			t.Fatalf("binding read: %s", raw)
		}
		return &out
	}
	subjects := roleBindingServeSubjects()
	firstNode := v1.NewRoutedReceiptServiceClient(roleBindingMachineConnection(t, roleBindingFirstWorkGRPC, serverPEM, machines.authorized))
	secondNode := v1.NewRoutedReceiptServiceClient(roleBindingMachineConnection(t, roleBindingSecondWorkGRPC, serverPEM, machines.authorized))
	acknowledge := func(revision uint64) {
		t.Helper()
		var permit domain.RoleBindingPlanPermit
		waitServeTestWithin(t, ctx, nil, 8*time.Second, "automatic binding assignment", func() bool {
			current, err := firstNode.CurrentRoleBinding(ctx, &v1.CurrentRoleBindingRequest{ResourceId: domain.RoleBindingResourceID(subjects[0])})
			return err == nil && json.Unmarshal(current.Permit, &permit) == nil && permit.TargetRevision == revision
		})
		if permit.NodeFence != revision || permit.ExpectedCurrentRevision != revision-1 {
			t.Fatalf("automatic native predecessor/fence: %+v", permit)
		}
		checkWork := func(phase v1.RoleBindingInstallationPhase, health v1.RoleBindingNativeHealth) {
			t.Helper()
			query := url.Values{"tenantId": {permit.TenantID}, "resourceId": {permit.ResourceID}, "workId": {permit.WorkID}}
			code, raw := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/commit-work?"+query.Encode(), nil, false)
			var response v1.GetCommitWorkResponse
			if code != 200 || protojson.Unmarshal(raw, &response) != nil || response.RoutedInstallation != nil || response.RoleBindingInstallation == nil {
				t.Fatalf("formal binding installation status %d: %s", code, raw)
			}
			s := response.RoleBindingInstallation
			if s.Phase != phase || s.NativeHealth != health || s.DesiredRevision != revision || s.AssignedRevision != revision || s.NodeId != permit.NodeID || s.NamespaceId != permit.NamespaceID {
				t.Fatalf("binding status separated from durable/native evidence: %s", raw)
			}
			if phase == v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED && (s.ConfirmedRevision != revision || s.ReceiptDigest == "") {
				t.Fatalf("confirmed binding lost signed readback: %s", raw)
			}
		}
		pendingHealth := v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED
		if revision > 1 {
			pendingHealth = v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_FRESH
		}
		checkWork(v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_AWAITING_CONFIRMATION, pendingHealth)
		receipt, err := domain.SignRoleBindingInstallation(domain.RoleBindingInstallation{SchemaVersion: domain.RoleBindingInstallationVersion, AuthorityID: config.Recovery.AuthorityID, Permit: permit, ObservedDigest: strings.Repeat("a", 64)}, key)
		if err != nil {
			t.Fatal(err)
		}
		raw := []byte(testJSON(t, receipt))
		if _, err := firstNode.ClaimRoleBindingObservation(ctx, &v1.ClaimRoleBindingObservationRequest{SignedReceipt: raw}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("unrecorded installation was allowed to claim health: %v", err)
		}
		if _, err := secondNode.ClaimRoleBindingObservation(ctx, &v1.ClaimRoleBindingObservationRequest{SignedReceipt: raw, ReconcileExpiredInstallation: true}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("reconciliation wire flag did not reach the live-permit rejection: %v", err)
		}
		if _, err := firstNode.RecordRoleBindingReceipt(ctx, &v1.RecordRoleBindingReceiptRequest{SignedReceipt: raw}); err != nil {
			t.Fatalf("formal binding acknowledgement: %v", err)
		}
		if _, err := secondNode.RecordRoleBindingReceipt(ctx, &v1.RecordRoleBindingReceiptRequest{SignedReceipt: raw}); err != nil {
			t.Fatalf("peer receipt replay: %v", err)
		}
		current, err := secondNode.CurrentRoleBinding(ctx, &v1.CurrentRoleBindingRequest{ResourceId: permit.ResourceID})
		if err != nil || !current.GetRecorded() {
			t.Fatalf("peer binding confirmation: %v", err)
		}
		checkWork(v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED)
		projection, err := secondNode.ClaimRoleBindingObservation(ctx, &v1.ClaimRoleBindingObservationRequest{SignedReceipt: raw})
		if err != nil || serveTestDigest(projection.GetArtifact()) != permit.ArtifactDigest {
			t.Fatalf("formal read-only observation projection: %v", err)
		}
		observe := func(state domain.RoleBindingObservationState, digest string, at time.Time) *v1.RecordRoleBindingObservationRequest {
			t.Helper()
			sample, err := domain.SignRoleBindingObservation(domain.RoleBindingObservation{SchemaVersion: domain.RoleBindingObservationVersion, Installation: receipt, State: state, NativeDigest: digest, ObservedAt: at.UTC().Format(time.RFC3339Nano)}, key)
			if err != nil {
				t.Fatal(err)
			}
			return &v1.RecordRoleBindingObservationRequest{SignedObservation: []byte(testJSON(t, sample))}
		}
		at := time.Now().UTC().Add(-10 * time.Second)
		matched := observe(domain.RoleBindingNativeMatched, receipt.Installation.ObservedDigest, at)
		reconciliation := proto.Clone(matched).(*v1.RecordRoleBindingObservationRequest)
		reconciliation.ReconcileExpiredInstallation = true
		if _, err := secondNode.RecordRoleBindingObservation(ctx, reconciliation); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("reconciliation wire flag bypassed the live-permit rejection: %v", err)
		}
		if _, err := firstNode.RecordRoleBindingObservation(ctx, matched); err != nil {
			t.Fatal(err)
		}
		checkWork(v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_FRESH)
		if _, err := secondNode.RecordRoleBindingObservation(ctx, observe(domain.RoleBindingNativeConflicted, serveTestDigest([]byte("fixture native conflict")), at.Add(time.Second))); err != nil {
			t.Fatal(err)
		}
		checkWork(v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_CONFLICTED)
		if _, err := firstNode.RecordRoleBindingObservation(ctx, matched); err != nil {
			t.Fatal(err)
		}
		checkWork(v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_CONFLICTED)
		if _, err := firstNode.RecordRoleBindingObservation(ctx, observe(domain.RoleBindingNativeUnknown, "", at.Add(2*time.Second))); err != nil {
			t.Fatal(err)
		}
		checkWork(v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_UNKNOWN)
		if _, err := secondNode.RecordRoleBindingObservation(ctx, observe(domain.RoleBindingNativeMatched, receipt.Installation.ObservedDigest, at.Add(3*time.Second))); err != nil {
			t.Fatal(err)
		}
		checkWork(v1.RoleBindingInstallationPhase_ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED, v1.RoleBindingNativeHealth_ROLE_BINDING_NATIVE_HEALTH_FRESH)
		foreign := receipt.Installation
		foreign.Permit.NodeID = "different-native-node"
		other, _ := domain.SignRoleBindingInstallation(foreign, key)
		if _, err := firstNode.RecordRoleBindingReceipt(ctx, &v1.RecordRoleBindingReceiptRequest{SignedReceipt: []byte(testJSON(t, other))}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("certificate borrowed a foreign node scope: %v", err)
		}
	}
	machine := "mtls:v1:" + serveTestDigest(machines.authorized.Certificate[0])
	change := initial[inventoryNativeScope.TenantID]
	change.OperationID = "binding-grants"
	change.ExpectedRevision = 1
	for _, subject := range subjects {
		resource := domain.RoleBindingResourceID(subject)
		for _, principal := range []string{actor, machine} {
			change.Commit = append(change.Commit, commitpolicy.Grant{Actor: principal, Resource: resource, Operation: controller.CommitIntentOperation})
			for _, operation := range []string{controller.IntentReadOperation, controller.WorkReadOperation, controller.WorkArtifactReadOperation} {
				change.Read = append(change.Read, policy.Grant{Actor: principal, Resource: resource, Operation: operation})
			}
		}
	}
	change.Commit = append(change.Commit, commitpolicy.Grant{Actor: actor, Resource: inventoryNativeScope.NodeID, Operation: domain.AuthOperationInventoryConfirm})
	runServeTestAuthorize(t, ctx, dir, operator, change, 2)
	provisioner := filepath.Join(dir, "binding-operator.json")
	writeServeTestJSON(t, provisioner, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	register := func(command, flag string, value any) {
		t.Helper()
		file := filepath.Join(dir, "binding-"+command+".json")
		writeServeTestJSON(t, file, value)
		if out, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", provisioner, flag, file).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", command, err, out)
		}
	}
	policyBytes := []byte(fmt.Sprintf(`{"schemaVersion":"switchyard.intent.v1","tenantId":%q,"defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`, inventoryNativeScope.TenantID))
	policySubmit := &v1.SubmitIntentRequest{TenantId: inventoryNativeScope.TenantID, ResourceId: "policy", RequestId: "binding-policy", IdempotencyKey: "binding-policy", IntentJson: policyBytes, Precondition: &v1.SubmitIntentRequest_CreateIfAbsent{CreateIfAbsent: true}}
	call(first, "/v1/intent:submit", policySubmit, 200)
	nodeConnection := roleBindingMachineConnection(t, inventoryFirstGRPC, serverPEM, machines.authorized)
	node := v1.NewNodeInventoryServiceClient(nodeConnection)
	boot := uuid.NewString()
	observations := make([]domain.InventoryObservation, 2)
	inputs := make([]domain.CompilationInputs, 2)
	for index, subject := range subjects {
		alias := "same-device"
		register("register-ingress-subject", "--subject", etcd.IngressSubjectRegistration{TenantID: subject.TenantID, NodeID: subject.NodeID, IngressPointID: subject.IngressPointID, SubjectID: subject.SubjectID, Alias: &alias})
		native := []string{"ap_a", "ap_b"}[index]
		snapshot := domain.InventorySnapshot{NativeVersion: "Linux signed API fixture v1", Complete: true, Visibility: domain.SubjectVisibilityUnknown, Interfaces: []domain.InventoryInterface{{InterfaceID: uuid.NewString(), Identity: domain.InventoryInterfaceUncertain, NativeConfigID: "fixture/" + native, NativeName: native, NativeDescription: "fixture ingress", AddressFamilies: []string{"ipv4", "ipv6"}, Link: domain.InventoryLinkUp, MTU: 1500}}}
		hash, err := snapshot.Hash()
		if err != nil {
			t.Fatal(err)
		}
		o := domain.InventoryObservation{SchemaVersion: domain.InventoryObservationVersion, AuthorityID: config.Recovery.AuthorityID, AuthorityEpoch: config.Recovery.Epoch, AuthorityGeneration: 1, Scope: domain.InventoryObservationScope{NodeRecoveryScope: inventoryNativeScope, IngressPointID: subject.IngressPointID}, Source: domain.InventorySource{Kind: domain.InventoryLinuxNetlink, NativeKey: "binding-fixture"}, BootID: boot, Sequence: 1, ObservedAt: time.Now().UTC().Add(-10 * time.Second).Format(time.RFC3339Nano), SnapshotHash: hash, Snapshot: snapshot}
		proof, err := domain.SignInventoryObservation(o, key)
		if err != nil {
			t.Fatal(err)
		}
		raw := []byte(testJSON(t, proof))
		if _, err := node.RecordInventoryObservation(ctx, &v1.RecordInventoryObservationRequest{SignedObservation: raw}); err != nil {
			t.Fatal(err)
		}
		confirm := &v1.ConfirmInterfaceIdentityRequest{TenantId: subject.TenantID, NodeId: subject.NodeID, NamespaceId: inventoryNativeScope.NamespaceID, IngressPointId: subject.IngressPointID, SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: o.Source.NativeKey, InterfaceId: snapshot.Interfaces[0].InterfaceID, OperationId: "binding-confirm-" + subject.SubjectID, ObservationSha256: serveTestDigest(raw)}
		call(first, "/v1/inventory/interface:confirm", confirm, 200)
		reference := domain.InventoryInterfaceReference{Scope: o.Scope, Source: o.Source, InterfaceID: snapshot.Interfaces[0].InterfaceID}
		inputs[index] = serveBindingInputs(t, subject, reference, native, "binding_"+native, 1)
		register("register-compilation-inputs", "--inputs", inputs[index])
		observations[index] = o
		if result := get(second, subject, 200); result.Revision != 0 || result.Binding == nil || result.Binding.Managed == nil || result.Binding.GetManaged() {
			t.Fatal("registered role silently acquired policy")
		}
	}
	managed := true
	configuration := &v1.RoleBindingConfig{SchemaVersion: domain.RoleBindingIntentVersion, Managed: &managed, Policy: &v1.RoleBindingPolicy{ResourceId: "policy", Revision: 1, Digest: serveTestDigest(policyBytes)}, Management: &v1.RoleBindingManagement{Interface: &v1.RoleBindingInterface{NamespaceId: inventoryNativeScope.NamespaceID, SourceKind: v1.InventorySourceKind_INVENTORY_SOURCE_KIND_LINUX_NETLINK, SourceKey: observations[0].Source.NativeKey, InterfaceId: observations[0].Snapshot.Interfaces[0].InterfaceID}, ConfirmationRevision: 1, Visibility: v1.RoleBindingVisibility_ROLE_BINDING_VISIBILITY_AGGREGATE, InternetDestinations: []string{"198.51.100.0/24", "2001:db8:2::/64"}, InternalDestinations: []string{"198.51.100.10/32", "2001:db8:2::10/128"}, ManagementDestinations: []string{"198.51.100.20/32", "2001:db8:2::20/128"}}}
	previewRequest := &v1.PreviewRoleBindingRequest{TenantId: subjects[0].TenantID, NodeId: subjects[0].NodeID, IngressPointId: subjects[0].IngressPointID, SubjectId: subjects[0].SubjectID, Binding: configuration, Precondition: &v1.PreviewRoleBindingRequest_CreateIfAbsent{CreateIfAbsent: true}}
	preview := func(client *http.Client, request *v1.PreviewRoleBindingRequest) *v1.PreviewRoleBindingResponse {
		t.Helper()
		raw := call(client, "/v1/role-binding:preview", request, 200)
		var out v1.PreviewRoleBindingResponse
		if protojson.Unmarshal(raw, &out) != nil || len(out.NativeChanges) != 1 || out.PlanHash == "" || len(out.NativeChanges[0].NativeJson) == 0 {
			t.Fatalf("binding native preview: %s", raw)
		}
		return &out
	}
	planned := preview(first, previewRequest)
	submit := &v1.SubmitRoleBindingRequest{TenantId: previewRequest.TenantId, NodeId: previewRequest.NodeId, IngressPointId: previewRequest.IngressPointId, SubjectId: previewRequest.SubjectId, Binding: configuration, RequestId: "binding-first", IdempotencyKey: "binding-first", Precondition: &v1.SubmitRoleBindingRequest_CreateIfAbsent{CreateIfAbsent: true}, PlanHash: planned.PlanHash}
	body, _ := protojson.Marshal(submit)
	if code, _ := serveTestRequest(t, ctx, first, http.MethodPost, "/v1/role-binding:submit", body, false); code != 403 {
		t.Fatalf("binding write lacked origin protection: %d", code)
	}
	machineFirst := v1.NewRoleBindingServiceClient(roleBindingMachineConnection(t, roleBindingFirstGRPC, serverPEM, machines.authorized))
	machineSecond := v1.NewRoleBindingServiceClient(roleBindingMachineConnection(t, roleBindingSecondGRPC, serverPEM, machines.authorized))
	if _, err := machineFirst.SubmitRoleBinding(ctx, submit); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("machine commit grant borrowed policy read: %v", err)
	}
	var committed v1.SubmitRoleBindingResponse
	if protojson.Unmarshal(call(first, "/v1/role-binding:submit", submit, 200), &committed) != nil || committed.Revision != 1 {
		t.Fatal("binding creation result")
	}
	var replay v1.SubmitRoleBindingResponse
	if protojson.Unmarshal(call(second, "/v1/role-binding:submit", submit, 200), &replay) != nil || !proto.Equal(&committed, &replay) {
		t.Fatal("cross-serve binding replay changed outcome")
	}
	acknowledge(1)
	if _, err := secondNode.CurrentRoleBinding(ctx, &v1.CurrentRoleBindingRequest{ResourceId: domain.RoleBindingResourceID(subjects[1])}); status.Code(err) != codes.NotFound {
		t.Fatalf("another access role inherited native execution: %v", err)
	}
	if result := get(second, subjects[0], 200); result.Revision != 1 || !result.Binding.GetManaged() {
		t.Fatal("committed binding not readable")
	}
	if result := get(first, subjects[1], 200); result.Revision != 0 || result.Binding.GetManaged() {
		t.Fatal("same alias at another ingress inherited policy")
	}
	foreign := proto.Clone(submit).(*v1.SubmitRoleBindingRequest)
	foreign.TenantId = "tenant-b"
	call(first, "/v1/role-binding:submit", foreign, 403)
	foreign = proto.Clone(submit).(*v1.SubmitRoleBindingRequest)
	foreign.IngressPointId = subjects[1].IngressPointID
	call(first, "/v1/role-binding:submit", foreign, 403)
	conflict := proto.Clone(submit).(*v1.SubmitRoleBindingRequest)
	conflict.Binding.Management.InternetDestinations = []string{"198.51.100.0/25", "2001:db8:2::/65"}
	call(second, "/v1/role-binding:submit", conflict, 409)
	policySubmit.Precondition = &v1.SubmitIntentRequest_ExpectedRevision{ExpectedRevision: 1}
	policySubmit.IntentJson = append(append([]byte(nil), policyBytes...), ' ')
	policySubmit.RequestId = "binding-policy-2"
	policySubmit.IdempotencyKey = "binding-policy-2"
	call(second, "/v1/intent:submit", policySubmit, 200)
	previewRequest.Precondition = &v1.PreviewRoleBindingRequest_ExpectedRevision{ExpectedRevision: 1}
	previewRequest.Binding = conflict.Binding
	planned = preview(second, previewRequest)
	if planned.Difference.AfterPolicy.Revision != 1 || planned.Difference.Kind != v1.RoleBindingChangeKind_ROLE_BINDING_CHANGE_KIND_MANAGEMENT_SCOPE {
		t.Fatal("template update replaced binding pin or hid scope change")
	}
	submit.Binding = previewRequest.Binding
	submit.Precondition = &v1.SubmitRoleBindingRequest_ExpectedRevision{ExpectedRevision: 1}
	submit.PlanHash = planned.PlanHash
	type raceResult struct {
		code int
		raw  []byte
	}
	results := make(chan raceResult, 2)
	for index, client := range []*http.Client{first, second} {
		request := proto.Clone(submit).(*v1.SubmitRoleBindingRequest)
		request.RequestId = fmt.Sprintf("binding-race-%d", index)
		request.IdempotencyKey = request.RequestId
		go func() {
			body, _ := protojson.Marshal(request)
			code, raw := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/role-binding:submit", body, true)
			results <- raceResult{code, raw}
		}()
	}
	wins, conflicts := 0, 0
	for range 2 {
		out := <-results
		switch out.code {
		case 200:
			wins++
		case 409:
			conflicts++
		default:
			t.Fatalf("binding race status %d: %s", out.code, out.raw)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatal("same baseline committed twice")
	}
	acknowledge(2)
	change.OperationID = "binding-machine-policy-read"
	change.ExpectedRevision = 2
	change.Read = append(change.Read, policy.Grant{Actor: machine, Resource: "policy", Operation: controller.IntentReadOperation})
	runServeTestAuthorize(t, ctx, dir, operator, change, 3)
	previewRequest.Precondition = &v1.PreviewRoleBindingRequest_ExpectedRevision{ExpectedRevision: 2}
	previewRequest.Binding.Policy.Revision = 2
	previewRequest.Binding.Policy.Digest = serveTestDigest(policySubmit.IntentJson)
	machinePlan, err := machineFirst.PreviewRoleBinding(ctx, previewRequest)
	if err != nil || machinePlan.Difference.Kind != v1.RoleBindingChangeKind_ROLE_BINDING_CHANGE_KIND_REBIND {
		t.Fatalf("machine binding preview: %+v %v", machinePlan, err)
	}
	submit.Binding = previewRequest.Binding
	submit.Precondition = &v1.SubmitRoleBindingRequest_ExpectedRevision{ExpectedRevision: 2}
	submit.PlanHash = machinePlan.PlanHash
	submit.RequestId = "binding-machine"
	submit.IdempotencyKey = "binding-machine"
	machineCommit, err := machineFirst.SubmitRoleBinding(ctx, submit)
	if err != nil || machineCommit.Revision != 3 {
		t.Fatalf("machine binding submit: %+v %v", machineCommit, err)
	}
	if result, err := machineSecond.SubmitRoleBinding(ctx, submit); err != nil || !proto.Equal(machineCommit, result) {
		t.Fatalf("machine cross-serve replay: %+v %v", result, err)
	}
	acknowledge(3)
	unauthorizedNode := v1.NewRoutedReceiptServiceClient(roleBindingMachineConnection(t, roleBindingFirstWorkGRPC, serverPEM, machines.unassigned))
	if _, err := unauthorizedNode.CurrentRoleBinding(ctx, &v1.CurrentRoleBindingRequest{ResourceId: committed.ResourceId}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unregistered certificate discovered node operations: %v", err)
	}
	unauthorized := v1.NewRoleBindingServiceClient(roleBindingMachineConnection(t, roleBindingFirstGRPC, serverPEM, machines.unassigned))
	if _, err := unauthorized.GetRoleBinding(ctx, &v1.GetRoleBindingRequest{TenantId: subjects[0].TenantID, NodeId: subjects[0].NodeID, IngressPointId: subjects[0].IngressPointID, SubjectId: subjects[0].SubjectID}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unassigned certificate read binding: %v", err)
	}
	previewRequest.Precondition = &v1.PreviewRoleBindingRequest_ExpectedRevision{ExpectedRevision: 3}
	planned = preview(first, previewRequest)
	inputs[0].Generation++
	register("register-compilation-inputs", "--inputs", inputs[0])
	stale := proto.Clone(submit).(*v1.SubmitRoleBindingRequest)
	stale.Precondition = &v1.SubmitRoleBindingRequest_ExpectedRevision{ExpectedRevision: 3}
	stale.PlanHash = planned.PlanHash
	stale.RequestId = "binding-stale"
	stale.IdempotencyKey = "binding-stale"
	call(first, "/v1/role-binding:submit", stale, 409)
	o := observations[0]
	o.Sequence++
	o.ObservedAt = time.Now().UTC().Add(-5 * time.Second).Format(time.RFC3339Nano)
	o.Snapshot.Interfaces = []domain.InventoryInterface{}
	o.SnapshotHash, _ = o.Snapshot.Hash()
	proof, _ := domain.SignInventoryObservation(o, key)
	if _, err := node.RecordInventoryObservation(ctx, &v1.RecordInventoryObservationRequest{SignedObservation: []byte(testJSON(t, proof))}); err != nil {
		t.Fatal(err)
	}
	call(first, "/v1/role-binding:preview", previewRequest, 412)
	if result, err := machineSecond.SubmitRoleBinding(ctx, submit); err != nil || !proto.Equal(result, machineCommit) {
		t.Fatalf("historical binding replay required current native facts: %v", err)
	}
	change.OperationID = "binding-remove-policy-read"
	change.ExpectedRevision = 3
	reads := change.Read[:0]
	for _, grant := range change.Read {
		if grant.Resource != "policy" {
			reads = append(reads, grant)
		}
	}
	change.Read = reads
	runServeTestAuthorize(t, ctx, dir, operator, change, 4)
	unmanaged := false
	previewRequest.Binding = &v1.RoleBindingConfig{SchemaVersion: domain.RoleBindingIntentVersion, Managed: &unmanaged}
	planned = preview(second, previewRequest)
	if planned.Difference.Kind != v1.RoleBindingChangeKind_ROLE_BINDING_CHANGE_KIND_UNBIND || planned.Difference.ConnectionEffect != v1.RoleBindingConnectionEffect_ROLE_BINDING_CONNECTION_EFFECT_RETURN_TO_NATIVE {
		t.Fatal("offline unbind did not explain native restoration")
	}
	submit.Binding = previewRequest.Binding
	submit.Precondition = &v1.SubmitRoleBindingRequest_ExpectedRevision{ExpectedRevision: 3}
	submit.PlanHash = planned.PlanHash
	submit.RequestId = "binding-unbind"
	submit.IdempotencyKey = "binding-unbind"
	var removed v1.SubmitRoleBindingResponse
	if protojson.Unmarshal(call(first, "/v1/role-binding:submit", submit, 200), &removed) != nil || removed.Revision != 4 {
		t.Fatal("unbind result")
	}
	acknowledge(4)
	if result := get(second, subjects[0], 200); result.Revision != 4 || result.Binding.GetManaged() || result.Binding.Policy != nil {
		t.Fatal("unbound revision not readable")
	}
	query := url.Values{"tenantId": {subjects[0].TenantID}, "resourceId": {removed.ResourceId}, "workId": {removed.WorkId}}
	code, raw := serveTestRequest(t, ctx, second, http.MethodGet, "/v1/commit-work?"+query.Encode(), nil, false)
	if code != 200 {
		t.Fatalf("binding publication work: %d %s", code, raw)
	}
	var work v1.GetCommitWorkResponse
	if protojson.Unmarshal(raw, &work) != nil || work.Revision != 4 || work.PlanHash != planned.PlanHash || work.ArtifactDigest == "" {
		t.Fatal("binding work lost publication identity")
	}
	auditKey := config.ETCD.Root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(subjects[0].TenantID)) + "/audit/" + base64.RawURLEncoding.EncodeToString([]byte(removed.WorkId))
	audit, err := intent.Get(ctx, auditKey)
	if err != nil || len(audit.Kvs) != 1 {
		t.Fatalf("binding audit reference: %v", err)
	}
	var record struct {
		Actor    string `json:"actor_id"`
		Work     string `json:"work_id"`
		Revision uint64 `json:"revision"`
	}
	if json.Unmarshal(audit.Kvs[0].Value, &record) != nil || record.Actor != actor || record.Work != removed.WorkId || record.Revision != 4 {
		t.Fatal("binding audit did not use authenticated actor/work")
	}
	change.OperationID = "binding-revoke"
	change.ExpectedRevision = 4
	change.Commit = initial[inventoryNativeScope.TenantID].Commit
	runServeTestAuthorize(t, ctx, dir, operator, change, 5)
	call(second, "/v1/role-binding:submit", submit, 403)
	t.Log("formal HTTPS/mTLS APIs across two serve processes verified scoped binding reads, CAS, template pinning, stale inputs, automatic exact Work assignments, certificate-scoped signed acknowledgement/replay and offline owned unbind; signed fixture inputs/receipts did not imply native installation")
}
