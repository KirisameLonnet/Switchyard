//go:build linux

package etcd

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestDevicePolicyReverseDisjointSource(t *testing.T) {
	view, found, requested, err := recheckDevicePolicyWithInstalledMesh(t, "192.0.2.4/32")
	if err != nil || !found || view.State != "registered" {
		t.Fatalf("a disjoint source %s could not reuse its verified target: %+v %v", requested, view, err)
	}
}

func TestDevicePolicyReverseOverlappingSource(t *testing.T) {
	_, found, requested, err := recheckDevicePolicyWithInstalledMesh(t, "192.0.2.3/32")
	conflict, present := DevicePolicyConflictSource(err)
	if !found || !errors.Is(err, ErrDevicePolicyTargetOccupied) || !present || conflict != requested {
		t.Fatalf("expected the occupied source to be the caller's confirmed host %s, got %s (%v)", requested, conflict, err)
	}
	if strings.Contains(err.Error(), "mesh-private-device") {
		t.Fatalf("the conflict leaked the other deployment's selector: %v", err)
	}
}

func TestDevicePolicyReverseCapabilityMissingLeavesAuthorityUntouched(t *testing.T) {
	_, _, _, err := recheckDevicePolicyWithInstalledMesh(t, "192.0.2.4/32", func(f inventoryAuthorityFixture, request controller.AtomicCommit, subject domain.RoleBindingSubject) {
		before, err := f.primary.Get(f.ctx, f.root, clientv3.WithPrefix(), clientv3.WithCountOnly())
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = f.store.DevicePolicyTarget(f.ctx, request, f.scope.NodeRecoveryScope, subject)
		if diagnostic, ok := controller.CompilationRejectionDiagnostic(err); !ok || diagnostic.Code != string(domain.ErrPFContinuationCapability) {
			t.Fatalf("old agent did not get the public capability reason: %+v %v", diagnostic, err)
		}
		after, err := f.primary.Get(f.ctx, f.root, clientv3.WithPrefix(), clientv3.WithCountOnly())
		if err != nil || before.Header.Revision != after.Header.Revision || before.Count != after.Count {
			t.Fatalf("checking capability changed authority records: %v", err)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func recheckDevicePolicyWithInstalledMesh(t *testing.T, meshSource string,
	probe ...func(inventoryAuthorityFixture, controller.AtomicCommit, domain.RoleBindingSubject),
) (DevicePolicyTargetRegistrationView, bool, netip.Prefix, error) {
	t.Helper()
	f := newInventoryAuthorityFixtureForNode(t, "node-"+strings.Repeat("b", 64))
	f.source.Kind = domain.InventoryOPNsenseConfigd
	scope := f.scope.NodeRecoveryScope
	subject, source := reverseDevicePolicySource(t, f)
	const mesh, actor = "reverse-mesh", "operator"
	target := domain.EnrolledPolicyTargetResourceID(scope)
	auth, fence := deviceWorkspaceGrants(t, f, actor, []string{target, mesh, domain.RoleBindingResourceID(subject)})
	request := controller.AtomicCommit{TenantID: scope.TenantID, ActorID: actor, ResourceID: target, AuthorizationFence: fence}
	registration, err := f.store.StartDevicePolicyTargetRegistration(f.ctx, request, scope, "seal-reverse-target", auth)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := f.store.PollDevicePolicyTargetRegistration(f.ctx, scope, target)
	if err != nil || challenge == nil || challenge.ID != registration.ID {
		t.Fatalf("the target has no registration challenge: %+v %v", challenge, err)
	}
	neutral := enrolledNeutralPFFixture(t, *challenge, source.String())
	result, err := domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{
		Challenge: *challenge, ObservedAt: time.Now().UTC(), OPNsense: neutral,
	}, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportDevicePolicyTargetRegistration(f.ctx, scope, result); err != nil {
		t.Fatal(err)
	}
	seedReverseDevicePolicyMesh(t, f, mesh, netip.MustParsePrefix(meshSource))
	for _, check := range probe {
		check(f, request, subject)
	}
	view, found, err := f.store.RecheckMeshDevicePolicyTarget(f.ctx, request, scope, subject, auth)
	if err == nil && view.ID != registration.ID {
		t.Fatalf("rechecking should reuse the existing signed registration: %+v", view)
	}
	return view, found, source, err
}

func reverseDevicePolicySource(t *testing.T, f inventoryAuthorityFixture, supported ...bool) (domain.RoleBindingSubject, netip.Prefix) {
	t.Helper()
	scope := f.scope.NodeRecoveryScope
	observation := f.observation(t, uuid.NewString(), "", 1, time.Now()).Observation
	observation.Snapshot.NativeVersion = domain.OPNsenseScopedRuleVersion
	if len(supported) > 0 && supported[0] {
		observation.Snapshot.PFContinuationVersion = domain.PFRouteContinuationVersion
	}
	attachment := &observation.Snapshot.Interfaces[0]
	attachment.NativeConfigID, attachment.NativeName = "interfaces/lan", "igb0"
	client := domain.InventoryClient{
		Kind: "lan", LocalKey: "02:00:00:00:00:01", Addresses: []string{"192.0.2.3/32"},
		InterfaceID: attachment.InterfaceID, Visibility: domain.SubjectIndividual, State: "observed", Sources: []string{"dhcp-v4"},
	}
	client.CandidateID = domain.InventoryClientFingerprint(f.scope, f.source, client)
	observation.Snapshot.Clients = &domain.InventoryClientCensus{
		SchemaVersion: domain.NativeClientCensusVersion, Complete: true,
		Interfaces: []string{attachment.InterfaceID}, Coverage: []string{"dhcp-v4"}, Clients: []domain.InventoryClient{client},
	}
	observation.SnapshotHash = hashInventorySnapshot(t, observation.Snapshot)
	proof := f.sign(t, observation)
	if err := f.store.RecordInventoryObservation(f.ctx, scope, proof); err != nil {
		t.Fatal(err)
	}
	digest := digestBytes(reverseDevicePolicyJSON(t, proof))
	subject := domain.RoleBindingSubject{
		TenantID: scope.TenantID, NodeID: scope.NodeID, IngressPointID: f.scope.IngressPointID, SubjectID: "local-device",
	}
	registration := IngressSubjectRegistration{
		TenantID: subject.TenantID, NodeID: subject.NodeID, IngressPointID: subject.IngressPointID, SubjectID: subject.SubjectID,
		Discovery: &domain.InventoryClientRegistration{
			NamespaceID: scope.NamespaceID, Source: f.source, CandidateID: client.CandidateID, ObservationDigest: digest,
		},
	}
	if err := f.store.RegisterIngressSubject(f.ctx, reverseDevicePolicyJSON(t, registration)); err != nil {
		t.Fatal(err)
	}
	ref := domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: attachment.InterfaceID}
	confirmed, err := f.store.ConfirmInventoryInterface(f.ctx, reverseDevicePolicyJSON(t, domain.InventoryConfirmationRequest{
		Reference: ref, OperationID: "confirm-local-device-ingress", ObservationSHA256: digest,
	}))
	if err != nil {
		t.Fatal(err)
	}
	binding := domain.RoleBindingIntent{
		SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject, Managed: true,
		Policy: &domain.RoleBindingPolicy{TenantID: subject.TenantID, ResourceID: "local-policy", Revision: 1, Digest: strings.Repeat("1", 64)},
		Management: &domain.RoleBindingManagement{
			Interface: ref, ConfirmationRevision: confirmed.Revision, Visibility: domain.SubjectIndividual,
			InternetDestinations: templateDeviceScope().InternetDestinations,
			InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{},
		},
	}
	selected, pins, err := f.store.pinDevicePolicyFacts(f.ctx, domain.RoleBindingVersion{Revision: 1, Intent: binding})
	if err != nil || len(pins) == 0 || len(selected.Sources) != 1 ||
		selected.Sources[0] != netip.MustParsePrefix("192.0.2.3/32") {
		t.Fatalf("verified source and its transaction pins were not resolved: %+v %v", selected, err)
	}
	target, targetPins, err := f.store.pinDevicePolicySource(f.ctx, scope, subject, nil)
	if err != nil || len(targetPins) == 0 || target.NativeDevice != selected.NativeDevice ||
		target.NativeInterfaceKey != selected.NativeInterfaceKey || !slices.Equal(target.Sources, selected.Sources) {
		t.Fatalf("the target and binding paths resolved different native sources: %+v %v", target, err)
	}
	return subject, selected.Sources[0]
}

// The fixture signs a valid scoped projection and seeds its exact durable
// receipt and assignment pairs. It exercises the production verifier over
// etcd and does not represent installation on an appliance.
func seedReverseDevicePolicyMesh(t *testing.T, f inventoryAuthorityFixture, resource string, source netip.Prefix) {
	t.Helper()
	projection, activation, hash := preparedPFStageTestProjection(t, f.scope.NodeRecoveryScope, source)
	scope := f.scope.NodeRecoveryScope
	local := activation.Platform
	artifactDigest := strings.Repeat("2", 64)
	assignment := domain.RouteStageAssignment{
		Scope: scope, Platform: local, AuthorityID: f.head.AuthorityID, Epoch: f.head.Epoch, AuthorityGeneration: f.head.Generation,
		Fence: 1, ProjectedArtifactDigest: digestBytes(projection), Release: domain.RouteStageRelease{
			ResourceID: resource, WorkID: "work-" + artifactDigest, Revision: 1, InputGeneration: 1, PlanHash: hash, ArtifactDigest: artifactDigest,
		},
	}
	now := time.Now().UTC()
	permit := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: assignment,
		Target: activation, AttemptFence: 1, OperationID: "reverse-mesh-active",
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Second).Format(time.RFC3339Nano)}
	receipt, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{
		SchemaVersion: domain.RouteStageReceiptVersion, Permit: permit, ObservedAt: permit.IssuedAt, ObservationDigest: artifactDigest, JournalDigest: artifactDigest,
	}, f.signing)
	if err != nil {
		t.Fatal(err)
	}
	receiptJSON := string(reverseDevicePolicyJSON(t, receipt))
	assignmentJSON := string(reverseDevicePolicyJSON(t, stagedRouteAssignment{Assignment: assignment, Projection: projection}))
	currentJSON := string(reverseDevicePolicyJSON(t, currentRecord{Revision: 1, Digest: artifactDigest, WorkID: assignment.Release.WorkID}))
	key := keysFor(f.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource}, 0, "").current
	if _, err := f.primary.Txn(f.ctx).Then(
		clientv3.OpPut(key, currentJSON),
		clientv3.OpPut(meshRoutingOwnerKey(f.root, scope.NodeID, scope.NamespaceID), component(scope.TenantID)+"."+component(resource)),
		clientv3.OpPut(routeStageAssignmentKey(f.root, scope), assignmentJSON),
		clientv3.OpPut(routeStageAssignmentHistory(f.root, assignment), assignmentJSON),
		clientv3.OpPut(routeStageConfirmedKey(f.root, scope), receiptJSON),
		clientv3.OpPut(routeStageReceiptKey(f.root, scope, permit.OperationID), receiptJSON),
	).Commit(); err != nil {
		t.Fatal(err)
	}
}

func preparedPFStageTestProjection(t *testing.T, scope domain.NodeRecoveryScope, source netip.Prefix) ([]byte, domain.RouteStageIdentity, string) {
	t.Helper()
	const subject = "mesh-private-device"
	model := deviceWorkspaceNativeModel(scope, source.String())
	model.Sources[0].SubjectID = subject
	destination := netip.MustParsePrefix("203.0.113.90/32")
	policy := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}, Rules: []domain.Rule{{
		ID: "mesh-route", Match: domain.Match{Sources: []netip.Prefix{source}, Destinations: []netip.Prefix{destination},
			Protocols: []uint8{6}, DestinationPorts: []domain.PortRange{{First: 80, Last: 80}}},
		Action: domain.Action{Kind: domain.ActionRoute, Egress: model.Egresses[0].ID},
	}}}
	program, err := compiler.CompileOPNsensePolicyProgram(scope.TenantID, policy, model)
	if err != nil {
		t.Fatal(err)
	}
	routeIndex := slices.IndexFunc(program.Rules, func(rule domain.OPNsensePolicyRule) bool { return rule.Action == domain.ActionRoute })
	if routeIndex < 0 {
		t.Fatal("fixture generated no PF route")
	}
	prep := deviceWorkspacePFProof(program).Preparation
	gateway := model.Egresses[0].Gateway
	plan := compiler.OPNsenseStagedPlan{Native: compiler.OPNsenseNativePlan{
		NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, Policy: &prep,
		ManagedIngress: []compiler.OPNsenseManagedIngress{{SubjectID: subject, Device: model.Sources[0].Device, Source: source.Addr()}},
	}, PreparedPaths: []domain.InventoryOPNsensePreparedPath{{
		PreparationDigest: prep.Digest(), RuleUUID: program.Rules[routeIndex].UUID, Protocol: 6, DestinationPort: 80, Destination: destination.Addr(),
		NextHop: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Destination: gateway.NextHop,
			Device: gateway.Device, Prefix: netip.MustParsePrefix("172.19.0.0/30")},
		Return: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema, Destination: source.Addr(),
			Device: model.Sources[0].Device, Prefix: netip.MustParsePrefix("192.0.2.0/24")},
	}}}
	local := stageProjectionScope(scope, string(compiler.RoutePlatformOPNsense))
	other := compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: "terminal", NamespaceID: "root"}, Platform: compiler.RoutePlatformOpenWrt}
	scopes := []compiler.StagedRouteScope{local, other}
	artifactDigest, otherDigest := digestBytes(reverseDevicePolicyJSON(t, plan)), strings.Repeat("2", 64)
	var steps []domain.NativePlanStep
	for i, node := range scopes {
		digest := []string{artifactDigest, otherDigest}[i]
		var prerequisites []string
		for _, stage := range []domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress} {
			id := compiler.StagedRouteStepID(node, stage)
			steps = append(steps, domain.NativePlanStep{ID: id, NodeID: node.NodeID, Stage: stage, ArtifactDigest: digest})
			prerequisites = append(prerequisites, id)
		}
		steps = append(steps, domain.NativePlanStep{ID: compiler.StagedRouteStepID(node, domain.ActivateIngress),
			NodeID: node.NodeID, Stage: domain.ActivateIngress, ArtifactDigest: digest, Prerequisites: prerequisites})
	}
	inputs := domain.SnapshotManifest{CompilerVersion: compiler.MixedRouteReleaseCompilerV3}
	for _, kind := range []domain.SnapshotKind{domain.SnapshotIntent, domain.SnapshotInventory, domain.SnapshotCapabilities, domain.SnapshotSources} {
		inputs.Snapshots = append(inputs.Snapshots, domain.SnapshotRef{Kind: kind, Version: "reverse-fixture", Digest: otherDigest})
	}
	ir := []byte("reverse mesh fixture")
	identity, err := compiler.BindNativePlan(scope.TenantID, inputs, ir, steps)
	if err != nil {
		t.Fatal(err)
	}
	raw := reverseDevicePolicyJSON(t, compiler.StagedRouteNodeArtifact{
		SchemaVersion: compiler.StagedRouteNodeArtifactSchema, Inputs: inputs, IRDigest: digestBytes(ir),
		Scopes: scopes, Steps: identity.Steps, OPNsense: &plan,
	})
	_, op, err := compiler.VerifyStagedRouteNodeArtifact(raw, scope.TenantID, local, domain.ActivateIngress, identity.Hash)
	if err != nil {
		t.Fatalf("invalid fixture projection: %v", err)
	}
	return raw, op.Local.Identity(scope.TenantID), identity.Hash
}

func reverseDevicePolicyJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
