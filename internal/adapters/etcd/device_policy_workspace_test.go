//go:build linux

package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
	"switchyard/internal/service/egress"
)

type devicePolicyEgressDenied struct {
	DevicePolicyAuthorizer
	resource string
}

type readOnlyEgressReferenceGrants struct{ egress.RegistrationGrants }

func (a devicePolicyEgressDenied) AuthorizeIntentRead(ctx context.Context, actor, tenant, resource string) (controller.CommitAuthorization, error) {
	if resource == a.resource {
		return controller.CommitAuthorization{}, controller.ErrForbidden
	}
	return a.DevicePolicyAuthorizer.AuthorizeIntentRead(ctx, actor, tenant, resource)
}

func TestDevicePolicyWorkspacePublishesRegisteredHostAndWorkAtomically(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	f.source.Kind = domain.InventoryOPNsenseConfigd
	scope := f.scope.NodeRecoveryScope
	const actor, native, reader = "operator", "native-policy", "egress-reader"
	createPackage := domain.PolicyPackageCreate{TenantID: scope.TenantID, OperationID: "device-policy-source", Name: "设备策略"}
	packageID := domain.PolicyPackageID(scope.TenantID, actor, createPackage.OperationID)
	subject := domain.RoleBindingSubject{TenantID: scope.TenantID, NodeID: scope.NodeID, IngressPointID: f.scope.IngressPointID, SubjectID: "registered-host"}
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	subjectB, subjectC := subject, subject
	subjectB.SubjectID, subjectC.SubjectID = "registered-host-b", "registered-host-c"
	egressCreate := domain.CreateEgressRegistration{TenantID: scope.TenantID, OperationID: "register-proxy-exit", Name: "代理出口"}
	egressResource := egressCreate.ResourceID(actor)
	auth, fence := deviceWorkspaceGrants(t, f, actor, []string{native, packageID, "other-native-target",
		domain.RoleBindingResourceID(subject), domain.RoleBindingResourceID(subjectB), domain.RoleBindingResourceID(subjectC), egressResource},
		policy.Grant{Actor: actor, Resource: scope.NodeID, Operation: domain.AuthOperationInventorySubjectList},
		policy.Grant{Actor: reader, Resource: egressResource, Operation: controller.IntentReadOperation})
	initial := f.observation(t, uuid.NewString(), "", 1, time.Now()).Observation
	initial.Snapshot.NativeVersion = domain.OPNsenseScopedRuleVersion
	initial.Snapshot.Interfaces[0].NativeConfigID, initial.Snapshot.Interfaces[0].NativeName = "interfaces/lan", "igb0"
	proxyPath := domain.InventoryEgressPath{Family: "ipv4", NativeDevice: "wg2", Gateway: "172.19.0.2"}
	exit := domain.InventoryInterface{InterfaceID: "verified-exit", Identity: domain.InventoryInterfaceKnown, NativeName: "wg2", NativeConfigID: "interfaces/opt2",
		AddressFamilies: []string{"ipv4"}, Link: domain.InventoryLinkUp, MTU: 1500, EgressPaths: []domain.InventoryEgressPath{proxyPath}}
	initial.Snapshot.Interfaces = append(initial.Snapshot.Interfaces, exit)
	devices := []domain.InventoryClient{
		{Kind: "lan", LocalKey: "02:00:00:00:00:01", Addresses: []string{"192.0.2.3/32"}, Sources: []string{"dhcp-v4"}},
		{Kind: "lan", LocalKey: "02:00:00:00:00:02", Addresses: []string{"192.0.2.4/32"}, Sources: []string{"dhcp-v4"}},
		{Kind: "lan", LocalKey: "02:00:00:00:00:03", Addresses: []string{"192.0.2.5/32"}, Sources: []string{"dhcp-v4"}},
	}
	for i := range devices {
		d := &devices[i]
		d.InterfaceID = initial.Snapshot.Interfaces[0].InterfaceID
		d.Visibility, d.State = domain.SubjectIndividual, "observed"
		d.CandidateID = domain.InventoryClientFingerprint(f.scope, f.source, *d)
	}
	device := devices[0]
	clientRows := slices.Clone(devices)
	slices.SortFunc(clientRows, func(a, b domain.InventoryClient) int { return strings.Compare(a.CandidateID, b.CandidateID) })
	initial.Snapshot.Clients = &domain.InventoryClientCensus{SchemaVersion: domain.NativeClientCensusVersion, Complete: true,
		Interfaces: []string{device.InterfaceID}, Coverage: []string{"dhcp-v4"}, Clients: clientRows}
	deviceIndex := slices.IndexFunc(clientRows, func(d domain.InventoryClient) bool { return d.CandidateID == device.CandidateID })
	recordObservation := func(o domain.InventoryObservation) string {
		t.Helper()
		o.SnapshotHash = hashInventorySnapshot(t, o.Snapshot)
		proof := f.sign(t, o)
		if err := f.store.RecordInventoryObservation(f.ctx, scope, proof); err != nil {
			t.Fatal(err)
		}
		return digestBytes(encode(proof))
	}
	digest := recordObservation(initial)
	for i, role := range []domain.RoleBindingSubject{subject, subjectB, subjectC} {
		alias := role.SubjectID
		if role == subject {
			alias = "前台设备"
		}
		if err := f.store.RegisterIngressSubject(f.ctx, encode(IngressSubjectRegistration{TenantID: scope.TenantID, NodeID: scope.NodeID,
			IngressPointID: role.IngressPointID, SubjectID: role.SubjectID, Alias: &alias, Discovery: &domain.InventoryClientRegistration{NamespaceID: scope.NamespaceID,
				Source: f.source, CandidateID: devices[i].CandidateID, ObservationDigest: digest}})); err != nil {
			t.Fatal(err)
		}
	}
	ref := domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: device.InterfaceID}
	confirmation, err := f.store.ConfirmInventoryInterface(f.ctx, encode(domain.InventoryConfirmationRequest{Reference: ref,
		OperationID: "verify-lan", ObservationSHA256: digest}))
	if err != nil {
		t.Fatal(err)
	}
	egressRef := domain.InventoryInterfaceReference{Scope: f.scope, Source: f.source, InterfaceID: exit.InterfaceID}
	_, err = f.store.ConfirmInventoryInterface(f.ctx, encode(domain.InventoryConfirmationRequest{Reference: egressRef, OperationID: "verify-proxy-exit", ObservationSHA256: digest}))
	if err != nil {
		t.Fatal(err)
	}
	egressCreate.Selection = domain.InventoryEgressSelection{Interface: egressRef, ObservationSHA256: digest, ConfirmationRevision: 1, PathIDs: []string{proxyPath.ObservationID(egressRef)}}
	registeredEgress, err := f.store.ReserveEgressRegistration(f.ctx, actor, fence, egressCreate, true)
	if err != nil {
		t.Fatal(err)
	}
	policyBody := encode(map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": scope.TenantID,
		"defaultAction": map[string]string{"kind": "route", "egress": registeredEgress.EgressID}, "rules": []string{}, "addressGroups": []string{}})
	if _, err := f.store.ReservePolicyPackageDraft(f.ctx, actor, fence, createPackage, policyBody); err != nil {
		t.Fatal(err)
	}
	storeCommit := func(resource, op string, content []byte, hash string) (controller.CommitResult, error) {
		r := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource, ActorID: actor, AuthorizationFence: fence,
			Precondition: controller.CreateIfAbsent, RequestID: op, IdempotencyKey: op, Content: content, PlanHash: hash}
		r.Digest = digestRequest(r)
		return f.store.CommitIntent(f.ctx, r)
	}
	if _, err := storeCommit(packageID, "publish-package", policyBody, ""); err != nil {
		t.Fatal(err)
	}
	refsScope := controller.AtomicIntentRead{TenantID: scope.TenantID, ResourceID: egressResource, AuthorizationFence: fence}
	draftCreate := domain.PolicyPackageCreate{TenantID: scope.TenantID, OperationID: "egress-ref-draft", Name: "引用出口的草稿"}
	draft, err := f.store.ReservePolicyPackageDraft(f.ctx, actor, fence, draftCreate, policyBody)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := f.store.LookupEgressRegistrationReferences(f.ctx, refsScope)
	if err != nil || refs.Revision != 1 || len(refs.Devices) != 0 || len(refs.Policies) != 2 ||
		!slices.ContainsFunc(refs.Policies, func(ref domain.EgressPolicyReference) bool {
			return ref.ResourceID == packageID && ref.PublishedRevision == 1
		}) ||
		!slices.ContainsFunc(refs.Policies, func(ref domain.EgressPolicyReference) bool {
			return ref.ResourceID == draft.ResourceID && ref.DraftRevision == 1
		}) {
		t.Fatalf("stable egress policy references before installation: %+v %v", refs, err)
	}
	if _, err := f.store.UpdateEgressRegistration(f.ctx, actor, fence, domain.UpdateEgressRegistration{
		TenantID: scope.TenantID, ResourceID: egressResource, ExpectedRevision: 1, Archive: true,
	}); !errors.Is(err, domain.ErrEgressRegistrationInUse) {
		t.Fatalf("an egress referenced by policy but with no device could be archived: %v", err)
	}
	if _, err := f.store.UpdatePolicyPackageDraft(f.ctx, actor, fence, domain.PolicyPackageUpdate{TenantID: scope.TenantID,
		ResourceID: draft.ResourceID, ExpectedRevision: 1, Archive: true}, controller.CurrentIntentRecord{}); err != nil {
		t.Fatal(err)
	}
	r := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: native, ActorID: actor, AuthorizationFence: fence}
	if _, err := f.store.StartDevicePolicyTargetRegistration(f.ctx, controller.AtomicCommit{
		TenantID: scope.TenantID, ResourceID: packageID, ActorID: actor, AuthorizationFence: fence,
	}, scope, "refuse-existing-resource", auth); !errors.Is(err, controller.ErrInvalidRequest) {
		t.Fatalf("an already published resource was not reserved against admission: %v", err)
	}
	registration, err := f.store.StartDevicePolicyTargetRegistration(f.ctx, r, scope, "register-template", auth)
	if err != nil || registration.State != "pending" {
		t.Fatalf("begin read-only template registration: %+v %v", registration, err)
	}
	ticket, err := f.store.PollDevicePolicyTargetRegistration(f.ctx, scope, native)
	if err != nil || ticket == nil || ticket.ID != registration.ID {
		t.Fatalf("node challenge: %+v %v", ticket, err)
	}
	model := deviceWorkspaceNativeModel(scope, device.Addresses[0], devices[1].Addresses[0], devices[2].Addresses[0])
	unused := domain.OPNsensePolicyEgress{ID: "fallback", MinimumMTU: 1280, Gateway: domain.OPNsenseGateway{
		Name: "FALLBACK", InterfaceKey: "opt3", Device: "wg3", NextHop: netip.MustParseAddr("172.20.0.2")}}
	model.Egresses = append([]domain.OPNsensePolicyEgress{unused}, model.Egresses...)
	probe, err := compiler.CompileOPNsenseDevicePolicyTargetProbe(*ticket, model)
	if err != nil {
		t.Fatal(err)
	}
	evidence := deviceWorkspacePFProof(probe).Preparation
	evidence.OriginalRows = []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"><description>switchyard:device-policy:lease</description><sequence>10000</sequence><enabled>0</enabled><action>block</action><quick>1</quick><interface>lan</interface><interfacenot>0</interfacenot><direction>in</direction><ipprotocol>inet</ipprotocol><protocol>any</protocol><source_net>192.0.2.3/32</source_net><source_not>0</source_not><destination_net>any</destination_net><destination_not>0</destination_not><statetype>none</statetype></rule>`}
	var anchor bytes.Buffer
	encodeNative := json.NewEncoder(&anchor)
	encodeNative.SetEscapeHTML(false)
	if err := encodeNative.Encode(evidence.OriginalRows); err != nil {
		t.Fatal(err)
	}
	evidence.ProtectionGroupDigest = evidence.CandidateGroupDigest
	evidence.GroupBeforeDigest = digestBytes(bytes.TrimSuffix(anchor.Bytes(), []byte("\n")))
	signResult := func(value domain.OPNsensePolicyPreparation) domain.SignedDevicePolicyTargetResult {
		t.Helper()
		proof, err := domain.SignDevicePolicyTargetResult(domain.DevicePolicyTargetResult{Challenge: *ticket, ObservedAt: time.Now().UTC(), OPNsense: &value}, f.signing)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	occupied := evidence
	occupied.OriginalRows = append(append([]string(nil), evidence.OriginalRows...), "<rule/>")
	if err := f.store.ReportDevicePolicyTargetRegistration(f.ctx, scope, signResult(occupied)); err == nil {
		t.Fatal("reported active predecessor was admitted as a blank node")
	}
	registrationProof := signResult(evidence)
	other := scope
	other.NodeID = "different-node"
	if err := f.store.ReportDevicePolicyTargetRegistration(f.ctx, other, registrationProof); err == nil {
		t.Fatal("another node certificate could report this scope")
	}
	for range 2 {
		if err := f.store.ReportDevicePolicyTargetRegistration(f.ctx, scope, registrationProof); err != nil {
			t.Fatalf("register or replay signed template: %v", err)
		}
	}
	state, err := f.store.GetDevicePolicyTargetRegistration(f.ctx, r, scope, ticket.ID, auth)
	if err != nil || state.State != "registered" {
		t.Fatalf("registration result: %+v %v", state, err)
	}
	if revision, available, err := f.store.DevicePolicyTarget(f.ctx, r, scope); err != nil || revision != 0 || available == nil {
		t.Fatalf("first registration should expose a verified target without a published Work: r%d available=%v %v", revision, available, err)
	}
	keys := keysFor(f.root, r, 0, "")
	pointer, err := f.primary.Get(f.ctx, keys.current)
	if err != nil || len(pointer.Kvs) != 0 {
		t.Fatal("read-only registration created an intent or work")
	}
	collision := r
	collision.ResourceID = "other-native-target"
	if _, err := f.store.StartDevicePolicyTargetRegistration(f.ctx, collision, scope, "reject-second-resource", auth); !errors.Is(err, ErrDevicePolicyTargetOccupied) {
		t.Fatalf("the same node was admitted for a second resource: %v", err)
	}
	prefixes := templateDeviceScope().InternetDestinations
	intent := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject, Managed: true,
		Policy: &domain.RoleBindingPolicy{TenantID: scope.TenantID, ResourceID: packageID, Revision: 1, Digest: digestBytes(policyBody)},
		Management: &domain.RoleBindingManagement{Interface: ref, ConfirmationRevision: confirmation.Revision, Visibility: domain.SubjectIndividual,
			InternetDestinations: prefixes, InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}}
	change := domain.DevicePolicyDeploymentChange{Scope: scope, Binding: intent}
	if _, err := f.store.StartDevicePolicyPreparation(f.ctx, r, "prepare-denied-egress", change, devicePolicyEgressDenied{auth, egressResource}); !errors.Is(err, controller.ErrForbidden) {
		t.Fatalf("registered egress resolved without its exact read grant: %v", err)
	}
	prepared, err := f.store.StartDevicePolicyPreparation(f.ctx, r, "prepare-role", change, auth)
	if err != nil || prepared.State != "pending" || prepared.RoleRevision != 1 || prepared.NodeRevision != 1 {
		t.Fatalf("prepare: %+v %v", prepared.PolicyPreparationView, err)
	}
	if _, found, err := f.store.LookupDevicePolicyRoleDeployment(f.ctx, actor, scope, subject, auth); err != nil || found {
		t.Fatalf("preview changed the node workspace: %t, %v", found, err)
	}
	job, err := f.store.PollPolicyPreparation(f.ctx, scope, native)
	if err != nil || job == nil || job.DevicePolicyChange == nil {
		t.Fatalf("poll: %v", err)
	}
	p, err := compiler.DecodeDevicePolicyPreparation(*job)
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := compiler.ResolvePreparationIntent(*job)
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Policy.Rules) != 1 || analysis.Policy.Rules[0].Action.Egress != "proxy" || bytes.Contains(job.Candidate, []byte(registeredEgress.EgressID)) {
		t.Fatalf("published stable outlet did not translate to the verified native selector: %s", job.Candidate)
	}
	program, err := compiler.CompileOPNsensePolicyProgram(scope.TenantID, analysis.Policy, p.OPNsense.Model)
	if err != nil {
		t.Fatal(err)
	}
	// A fixture-signed result exercises real etcd authority and atomics.
	// It represents no appliance execution or installed traffic.
	candidateEvidence := deviceWorkspacePFProof(program)
	candidateEvidence.Preparation.OriginalRows = evidence.OriginalRows
	candidateEvidence.Preparation.GroupBeforeDigest = evidence.GroupBeforeDigest
	proof, err := domain.SignPolicyPreparationResult(*job, encode(candidateEvidence), "", f.signing)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := f.store.ReportPolicyPreparation(f.ctx, proof); err != nil {
		t.Fatalf("report: %v", err)
	}
	ready, err := f.store.GetDevicePolicyPreparation(f.ctx, r, prepared.JobID, auth)
	if err != nil || ready.State != "ready" || digestBytes(ready.Candidate) != digestBytes(job.Candidate) {
		t.Fatalf("ready: %+v %v", ready.PolicyPreparationView, err)
	}
	r.Content = ready.Candidate
	hash, err := f.store.PreviewCompilation(f.ctx, r)
	if err != nil || hash == "" {
		t.Fatalf("preview: %v", err)
	}
	changed := initial
	changed.Sequence++
	changed.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	changed.Snapshot.Clients.Clients[deviceIndex].Addresses = []string{"192.0.2.77/32"}
	recordObservation(changed)
	if _, err := storeCommit(native, "stale-native", r.Content, hash); err == nil {
		t.Fatal("a changed native classifier was accepted after preview")
	}
	initial.Sequence += 2
	initial.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	initial.Snapshot.Clients.Clients[deviceIndex].Addresses = []string{"192.0.2.3/32"}
	recordObservation(initial)
	initial.Sequence++
	initial.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	initial.Snapshot.Interfaces[1].EgressPaths[0].Gateway = "172.19.0.3"
	recordObservation(initial)
	if _, err := storeCommit(native, "stale-egress", r.Content, hash); err == nil {
		t.Fatal("an earlier preview installed after the registered gateway changed")
	}
	initial.Sequence++
	initial.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	initial.Snapshot.Interfaces[1].EgressPaths[0] = proxyPath
	recordObservation(initial)
	committed, err := storeCommit(native, "publish-native", r.Content, hash)
	if err != nil || committed.Revision != 1 {
		t.Fatalf("commit: %+v %v", committed, err)
	}
	catalogQuery := domain.InventoryCatalogQuery{Kind: domain.InventoryCatalogEgresses, TenantID: scope.TenantID, ResourceID: native}
	currentCatalog, err := f.store.ListInventoryCatalog(f.ctx, catalogQuery, actor, fence)
	if err != nil || len(currentCatalog.Egresses) != 1 || currentCatalog.Egresses[0].EgressID != "proxy" {
		t.Fatalf("current catalogue should describe the active lease: %+v %v", currentCatalog.Egresses, err)
	}
	catalogQuery.EgressTemplate = true
	options, err := f.store.ListInventoryCatalog(f.ctx, catalogQuery, actor, fence)
	if err != nil || len(options.Egresses) != 2 || !slices.ContainsFunc(options.Egresses, func(path domain.InventoryEgressCandidate) bool {
		return path.EgressID == unused.ID && path.PolicySelectable
	}) || options.InputGeneration >= currentCatalog.InputGeneration {
		t.Fatalf("device catalogue should retain unused verified template leases: %+v %v", options.Egresses, err)
	}
	workspace, err := f.primary.Get(f.ctx, devicePolicyWorkspaceKey(f.root, scope))
	if err != nil || len(workspace.Kvs) != 1 {
		t.Fatalf("read committed egress pins: %v", err)
	}
	frozenWorkspace, err := decodeDevicePolicyWorkspaceRecord(workspace.Kvs[0])
	if err != nil || len(frozenWorkspace.RegisteredEgresses) != 1 {
		t.Fatalf("workspace lost stable registration: %+v %v", frozenWorkspace.RegisteredEgresses, err)
	}
	frozenEgress := frozenWorkspace.RegisteredEgresses[0]
	if frozenEgress.Subject != subject || frozenEgress.Resolution.Registration.EgressID != registeredEgress.EgressID ||
		frozenEgress.Resolution.Registration.Revision != 1 || len(frozenEgress.Resolution.Endpoints) != 1 ||
		frozenEgress.Resolution.Endpoints[0].LeaseID != model.Lease.ID {
		t.Fatalf("workspace used a different role or lease: %+v", frozenEgress)
	}
	refs, err = f.store.LookupEgressRegistrationReferences(f.ctx, refsScope)
	if err != nil || len(refs.Policies) != 1 || refs.Policies[0].ResourceID != packageID || len(refs.Devices) != 1 ||
		refs.Devices[0].Scope != scope || refs.Devices[0].Subject != subject {
		t.Fatalf("stable egress references missed the exact current device or showed archived history: %+v %v", refs, err)
	}
	readReferences := func(caller string) *v1.EgressReferences {
		t.Helper()
		service, err := egress.NewRegistrationService(dnsRuleSourceBrowserIdentity{actor: caller}, auth, f.store, readOnlyEgressReferenceGrants{})
		if err != nil {
			t.Fatal(err)
		}
		view, err := service.GetEgressReferences(f.ctx, &v1.GetEgressReferencesRequest{TenantId: scope.TenantID, ResourceId: egressResource})
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	if view := readReferences(actor); !view.GetInUse() || view.GetHasHiddenReferences() || len(view.Policies) != 1 || len(view.Devices) != 1 ||
		view.Devices[0].GetSubjectId() != subject.SubjectID || view.Devices[0].GetName() != "前台设备" {
		t.Fatalf("authorized references lacked the exact policy and device: %v", view)
	}
	if view := readReferences(reader); !view.GetInUse() || !view.GetHasHiddenReferences() || len(view.Policies) != 0 || len(view.Devices) != 0 {
		t.Fatalf("a caller with only egress access received restricted reference details: %v", view)
	}
	if _, err := f.store.UpdateEgressRegistration(f.ctx, actor, fence, domain.UpdateEgressRegistration{
		TenantID: scope.TenantID, ResourceID: egressResource, ExpectedRevision: 1, Archive: true,
	}); !errors.Is(err, domain.ErrEgressRegistrationInUse) {
		t.Fatalf("an active registered path could be archived: %v", err)
	}
	if _, err := f.store.UpdatePolicyPackageDraft(f.ctx, actor, fence, domain.PolicyPackageUpdate{TenantID: scope.TenantID,
		ResourceID: packageID, ExpectedRevision: 1, Archive: true}, controller.CurrentIntentRecord{}); !errors.Is(err, domain.ErrPolicyPackageInUse) {
		t.Fatalf("a policy still bound to a device could be archived: %v", err)
	}
	renamed := "出口改名"
	if _, err := f.store.UpdateEgressRegistration(f.ctx, actor, fence, domain.UpdateEgressRegistration{
		TenantID: scope.TenantID, ResourceID: egressResource, ExpectedRevision: 1, Name: &renamed,
	}); err != nil {
		t.Fatalf("renaming an active registered path: %v", err)
	}
	view, found, err := f.store.LookupDevicePolicyRoleDeployment(f.ctx, actor, scope, subject, auth)
	if err != nil || !found || view.WorkID != committed.WorkID || view.NodeRevision != 1 || view.Version.Revision != 1 ||
		view.PlanHash != hash || view.Installation == nil || view.Installation.Phase == domain.RoutedInstallConfirmed {
		t.Fatalf("linked role Work: found=%t role=%d node=%d work=%q err=%v", found, view.Version.Revision, view.NodeRevision, view.WorkID, err)
	}
	previous, err := f.store.ReadDevicePolicyPublicationCandidate(f.ctx, r, prepared.JobID, auth)
	if err != nil || previous.BaseRevision != 0 || previous.Subject != subject {
		t.Fatalf("the original request was unavailable for exact replay: %v", err)
	}
	replayed, err := storeCommit(native, "publish-native", previous.Candidate, hash)
	if err != nil || replayed != committed {
		t.Fatalf("exact replay changed or lost the published Work: %+v %v", replayed, err)
	}
	updated := r
	updated.ExpectedRevision = committed.Revision
	updated.Content = nil
	bindingB, bindingC := intent, intent
	bindingB.Subject, bindingC.Subject = subjectB, subjectC
	batch := domain.DevicePolicyDeploymentBatch{Scope: scope, ExpectedNodeRevision: 1, Rows: []domain.DevicePolicyRoleChange{
		{Binding: bindingC, ExpectedRoleRevision: 1}, {Binding: bindingB},
	}}
	_, err = f.store.StartDevicePolicyBatchPreparation(f.ctx, updated, "batch-stale-row", batch, auth)
	var failedRow *DevicePolicyBatchRowError
	if !errors.As(err, &failedRow) || failedRow.Subject != subjectC || !errors.Is(err, domain.ErrRoleBindingRevision) {
		t.Fatalf("expected exact row revision error, got %v", err)
	}
	if _, found, err := f.store.LookupDevicePolicyRoleDeployment(f.ctx, actor, scope, subjectB, auth); found || err != nil {
		t.Fatalf("stale batch wrote its first valid row: found=%t err=%v", found, err)
	}
	batch.Rows[0].ExpectedRoleRevision = 0
	preview, err := f.store.StartDevicePolicyBatchPreparation(f.ctx, updated, "batch-prepare", batch, auth)
	if err != nil || preview.State != "pending" || preview.NodeRevision != 2 || len(preview.RoleRevisions) != 2 {
		t.Fatalf("begin batch: %+v %v", preview, err)
	}
	slices.Reverse(batch.Rows)
	retry, err := f.store.StartDevicePolicyBatchPreparation(f.ctx, updated, "batch-prepare", batch, auth)
	if err != nil || retry.JobID != preview.JobID {
		t.Fatalf("stable-id retry with reordered rows changed the preparation: %+v %v", retry, err)
	}
	sharedJob, err := f.store.PollPolicyPreparation(f.ctx, scope, native)
	if err != nil || sharedJob == nil || sharedJob.DevicePolicyBatch == nil || sharedJob.DevicePolicyChange != nil {
		t.Fatalf("pick up the signed batch rather than a legacy row: %+v %v", sharedJob, err)
	}
	batchProjection, err := compiler.DecodeDevicePolicyPreparation(*sharedJob)
	if err != nil {
		t.Fatal(err)
	}
	batchAnalysis, err := compiler.ResolvePreparationIntent(*sharedJob)
	if err != nil {
		t.Fatal(err)
	}
	batchProgram, err := compiler.CompileOPNsensePolicyProgram(scope.TenantID, batchAnalysis.Policy, batchProjection.OPNsense.Model)
	if err != nil || len(batchProgram.Model.Sources) != 3 {
		t.Fatalf("compiled candidate lost the existing device: %+v %v", batchProgram, err)
	}
	nodeEvidence := deviceWorkspacePFProof(batchProgram)
	nodeEvidence.Preparation.OriginalRows = evidence.OriginalRows
	nodeEvidence.Preparation.GroupBeforeDigest = evidence.GroupBeforeDigest
	batchProof, err := domain.SignPolicyPreparationResult(*sharedJob, encode(nodeEvidence), "", f.signing)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportPolicyPreparation(f.ctx, batchProof); err != nil {
		t.Fatalf("report batch preflight: %v", err)
	}
	original, err := f.store.ReadDevicePolicyPublicationCandidate(f.ctx, updated, sharedJob.JobID, auth)
	if err != nil || !slices.Equal(original.Subjects, []domain.RoleBindingSubject{subjectB, subjectC}) || original.BaseRevision != 1 {
		t.Fatalf("batch submission and retry didn't retain all identities: %+v %v", original, err)
	}
	updated.Content = original.Candidate
	updated.PlanHash, err = f.store.PreviewCompilation(f.ctx, updated)
	if err != nil || updated.PlanHash == "" {
		t.Fatalf("preview batch publication: %v", err)
	}
	updated.RequestID, updated.IdempotencyKey, updated.Precondition = "batch-commit", "batch-commit", controller.UpdateRevision
	updated.Digest = digestRequest(updated)
	deviceCIndex := slices.IndexFunc(clientRows, func(d domain.InventoryClient) bool { return d.CandidateID == devices[2].CandidateID })
	initial.Sequence++
	initial.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	initial.Snapshot.Clients.Clients[deviceCIndex].Addresses = []string{"192.0.2.99/32"}
	recordObservation(initial)
	if _, err := f.store.CommitIntent(f.ctx, updated); err == nil {
		t.Fatal("changed source of one row was published under the earlier batch preview")
	}
	if _, found, err := f.store.LookupDevicePolicyRoleDeployment(f.ctx, actor, scope, subjectB, auth); found || err != nil {
		t.Fatalf("a stale batch submitted another role: found=%t err=%v", found, err)
	}
	initial.Sequence++
	initial.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	initial.Snapshot.Clients.Clients[deviceCIndex].Addresses = devices[2].Addresses
	recordObservation(initial)
	newWork, err := f.store.CommitIntent(f.ctx, updated)
	if err != nil || newWork.Revision != 2 {
		t.Fatalf("publish one Work for the batch: %+v %v", newWork, err)
	}
	for _, role := range []domain.RoleBindingSubject{subject, subjectB, subjectC} {
		view, found, err := f.store.LookupDevicePolicyRoleDeployment(f.ctx, actor, scope, role, auth)
		if err != nil || !found || view.Version.Revision != 1 || view.NodeRevision != 2 || view.WorkID != newWork.WorkID {
			t.Fatalf("per-row revision or shared Work changed unexpectedly (role %s): %+v %v", role.SubjectID, view, err)
		}
	}

}

func deviceWorkspaceGrants(t *testing.T, f inventoryAuthorityFixture, actor string, resources []string, extraReads ...policy.Grant) (*authorizer.Authorizer, domain.AuthFencePreconditions) {
	t.Helper()
	tenant := f.scope.TenantID
	commit := commitpolicy.Snapshot{Schema: commitpolicy.MutationSnapshotSchema, Tenant: tenant, Version: "device-policy-test", Complete: true,
		Grants: []commitpolicy.Grant{
			{Actor: actor, Resource: tenant, Operation: domain.AuthOperationTenantManage},
			{Actor: actor, Resource: tenant, Operation: domain.AuthOperationNodeEnrollment},
		}}
	read := policy.Snapshot{Tenant: tenant, Version: commit.Version, Complete: true}
	read.Grants = append(read.Grants, policy.Grant{Actor: actor, Resource: f.scope.NodeID, Operation: domain.AuthOperationInventoryObservationRead})
	for _, resource := range resources {
		commit.Grants = append(commit.Grants, commitpolicy.Grant{Actor: actor, Resource: resource, Operation: controller.CommitIntentOperation})
		read.Grants = append(read.Grants, policy.Grant{Actor: actor, Resource: resource, Operation: domain.AuthOperationIntentRead})
	}
	read.Grants = append(read.Grants, extraReads...)
	description, err := authorizer.DescribeSnapshot(1, commit, read)
	if err != nil {
		t.Fatal(err)
	}
	fence := domain.AuthFence{TenantID: tenant, AuthorityEpoch: f.head.Epoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: description}
	keys := keysFor(f.root, controller.AtomicCommit{TenantID: tenant}, 0, "")
	prefix := f.root + "/tenants/" + component(tenant) + "/auth/snapshots/"
	encode := func(value any) string { raw, _ := json.Marshal(value); return string(raw) }
	if _, err := f.primary.Txn(f.ctx).Then(clientv3.OpPut(keys.fence, encode(fence)), clientv3.OpPut(keys.epoch, f.head.Epoch),
		clientv3.OpPut(prefix+"commit-intent", encode(commit)), clientv3.OpPut(prefix+"inventory-read", encode(read))).Commit(); err != nil {
		t.Fatal(err)
	}
	auth, err := authorizer.New(f.store)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := auth.AuthorizeCommit(f.ctx, actor, tenant, resources[0])
	if err != nil {
		t.Fatal(err)
	}
	pins, err := controller.AuthorizeFenceUse(decision.Fence, decision.Epoch, domain.AuthUseRequest{ActorID: actor, TenantID: tenant,
		ResourceID: resources[0], Operation: controller.CommitIntentOperation}, decision.Decision)
	if err != nil {
		t.Fatal(err)
	}
	return auth, pins
}

func templateDeviceScope() domain.LinuxBlockScope {
	return domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		InternalDestinations: []netip.Prefix{}, ManagementDestinations: []netip.Prefix{}}
}

func deviceWorkspaceNativeModel(scope domain.NodeRecoveryScope, hosts ...string) domain.OPNsensePolicyModel {
	var sources []domain.OPNsensePolicySource
	for _, host := range hosts {
		sources = append(sources, domain.OPNsensePolicySource{SubjectID: "legacy", InterfaceKey: "lan", Device: "igb0", Source: netip.MustParsePrefix(host)})
	}
	return domain.OPNsensePolicyModel{TenantID: scope.TenantID, NodeID: scope.NodeID, NamespaceID: scope.NamespaceID,
		SystemVersion: domain.OPNsenseScopedRuleVersion, Scope: templateDeviceScope(),
		Lease:   domain.OPNsensePolicyLease{ID: "device-policy", AnchorUUID: "12345678-1234-5678-9234-123456789abc", Sequence: 10000},
		Sources: sources,
		Egresses: []domain.OPNsensePolicyEgress{{ID: "proxy", MinimumMTU: 1280, Gateway: domain.OPNsenseGateway{
			Name: "PROXY", InterfaceKey: "opt2", Device: "wg2", NextHop: netip.MustParseAddr("172.19.0.2")}}},
	}
}

func deviceWorkspacePFProof(program domain.OPNsensePolicyProgram) compiler.OPNsensePolicyCapabilities {
	return compiler.OPNsensePolicyCapabilities{SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema, Preparation: domain.OPNsensePolicyPreparation{
		SchemaVersion: domain.OPNsensePolicyPreparationVersion, Program: program, OriginalRows: []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"></rule>`},
		CandidateGroupDigest: strings.Repeat("a", 64), ProtectionGroupDigest: strings.Repeat("b", 64), GroupBeforeDigest: strings.Repeat("c", 64),
		ExternalModelDigest: strings.Repeat("d", 64), NativeUnmanagedDigest: strings.Repeat("e", 64), NativeBeforeDigest: strings.Repeat("f", 64),
		NativeCandidateDigest: digestBytes(compiler.RenderOPNsensePolicy(program)), PathDigest: strings.Repeat("1", 64)}}
}
