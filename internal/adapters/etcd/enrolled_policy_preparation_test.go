//go:build linux

package etcd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/policy"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestEnrolledOPNsensePolicyExecutionIsBoundToVerifiedTargetAndCertificate(t *testing.T) {
	testEnrolledDevicePolicyExecution(t, domain.NodeEnrollmentOPNsense)
}

func TestEnrolledOpenWrtPolicyExecutionIsBoundToVerifiedTargetAndCertificate(t *testing.T) {
	testEnrolledDevicePolicyExecution(t, domain.NodeEnrollmentOpenWrt)
}

func testEnrolledDevicePolicyExecution(t *testing.T, platform domain.NodeEnrollmentPlatform) {
	t.Helper()
	f := newInventoryAuthorityFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	f.ctx = ctx
	const actor, sourcePolicy = "dynamic-device-admin", "enrolled-rules"
	spec := domain.NodeEnrollmentSpec{TenantID: f.scope.TenantID, Alias: "Enrolled router", Platform: platform, NamespaceID: "root", OperationID: "join-policy-node"}
	scope := domain.NodeRecoveryScope{TenantID: spec.TenantID, NodeID: "node-" + domain.NodeEnrollmentID(spec.TenantID, actor, spec.OperationID), NamespaceID: spec.NamespaceID}
	resource := domain.EnrolledPolicyTargetResourceID(scope)
	subject := domain.RoleBindingSubject{TenantID: scope.TenantID, NodeID: scope.NodeID, IngressPointID: "lan", SubjectID: "enrolled-host"}
	auth, fence := deviceWorkspaceGrants(t, f, actor, []string{resource, sourcePolicy, domain.RoleBindingResourceID(subject)},
		policy.Grant{Actor: actor, Resource: resource, Operation: domain.AuthOperationWorkRead})
	credential := strings.Repeat("b", 64)
	created, _, err := f.store.CreateNodeEnrollment(f.ctx, actor, fence, spec, credential)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := newEnrollmentTestIssuer(t)
	csrDigest, issue, err := issuer.PrepareCSR(enrollmentTestCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := f.store.RedeemNodeEnrollment(f.ctx, spec.TenantID, created.ID, credential, spec.Platform, base64.RawURLEncoding.EncodeToString(public), csrDigest, issue)
	if err != nil || enrolled.Scope != scope {
		t.Fatalf("redeem dynamic node: %v", err)
	}
	cert := enrolled.CurrentCertificate.SHA256()
	jsonBytes := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	source := domain.InventorySource{Kind: domain.InventoryOPNsenseConfigd, NativeKey: "configured"}
	nativeVersion, nativeName, configID, deviceAddress := domain.OPNsenseScopedRuleVersion, "igb0", "interfaces/lan", "192.0.2.3/32"
	if platform == domain.NodeEnrollmentOpenWrt {
		source.Kind = domain.InventoryOpenWrtNetifd
		nativeVersion, nativeName, configID, deviceAddress = "24.10.4", "lan", "network/lan", "10.64.10.11/32"
	}
	f.source = source
	observation := f.observation(t, uuid.NewString(), "", 1, time.Now()).Observation
	observation.Scope.NodeRecoveryScope = scope
	observation.Snapshot.NativeVersion = nativeVersion
	iface := &observation.Snapshot.Interfaces[0]
	iface.NativeName, iface.NativeConfigID = nativeName, configID
	client := domain.InventoryClient{InterfaceID: iface.InterfaceID, Kind: "lan", LocalKey: "02:00:00:00:00:04",
		Addresses: []string{deviceAddress}, Sources: []string{"dhcp-v4"}, Visibility: domain.SubjectIndividual, State: "observed"}
	client.CandidateID = domain.InventoryClientFingerprint(observation.Scope, source, client)
	observation.Snapshot.Clients = &domain.InventoryClientCensus{SchemaVersion: domain.NativeClientCensusVersion, Complete: true,
		Interfaces: []string{iface.InterfaceID}, Coverage: []string{"dhcp-v4"}, Clients: []domain.InventoryClient{client}}
	observation.SnapshotHash = hashInventorySnapshot(t, observation.Snapshot)
	signedObservation, err := domain.SignInventoryObservation(observation, private)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordEnrolledInventoryObservation(f.ctx, cert, signedObservation); err != nil {
		t.Fatal(err)
	}
	observedDigest := digestBytes(jsonBytes(signedObservation))
	if err := f.store.RegisterIngressSubject(f.ctx, jsonBytes(IngressSubjectRegistration{
		TenantID: subject.TenantID, NodeID: subject.NodeID, IngressPointID: subject.IngressPointID, SubjectID: subject.SubjectID,
		Discovery: &domain.InventoryClientRegistration{NamespaceID: scope.NamespaceID, Source: source, CandidateID: client.CandidateID, ObservationDigest: observedDigest},
	})); err != nil {
		t.Fatal(err)
	}
	ref := domain.InventoryInterfaceReference{Scope: observation.Scope, Source: source, InterfaceID: client.InterfaceID}
	confirmed, err := f.store.ConfirmInventoryInterface(f.ctx, jsonBytes(domain.InventoryConfirmationRequest{
		Reference: ref, OperationID: "confirm-enrolled-attachment", ObservationSHA256: observedDigest,
	}))
	if err != nil {
		t.Fatal(err)
	}
	policyBody := []byte(`{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"route","egress":"proxy"},"rules":[],"addressGroups":[]}`)
	request := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: sourcePolicy, ActorID: actor, AuthorizationFence: fence,
		RequestID: "publish-policy", IdempotencyKey: "publish-policy", Precondition: controller.CreateIfAbsent, Content: policyBody}
	request.Digest = digestRequest(request)
	if _, err := f.store.CommitIntent(f.ctx, request); err != nil {
		t.Fatal(err)
	}
	target := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource, ActorID: actor, AuthorizationFence: fence}
	registration, err := f.store.StartDevicePolicyTargetRegistration(f.ctx, target, scope, "bootstrap-enrolled", auth)
	if err != nil || registration.State != "pending" {
		t.Fatalf("bootstrapping request: %+v %v", registration, err)
	}
	if _, err := f.store.PollDevicePolicyTargetRegistration(f.ctx, scope, resource); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("static polling crossed into an enrolled challenge: %v", err)
	}
	ticket, err := f.store.PollEnrolledDevicePolicyTargetRegistration(f.ctx, scope, resource, cert)
	if err != nil || ticket == nil || ticket.Admission == nil || ticket.Admission.CertificateSHA256 != cert || ticket.Admission.Authority != f.store.IdentityAuthority() {
		t.Fatalf("challenge did not pin the exact mTLS admission: %v", err)
	}
	bootstrapFacts := domain.DevicePolicyTargetResult{Challenge: *ticket, ObservedAt: time.Now().UTC()}
	var neutral *domain.OPNsensePolicyPreparation
	if platform == domain.NodeEnrollmentOPNsense {
		neutral = enrolledNeutralPFFixture(t, *ticket, deviceAddress)
		bootstrapFacts.OPNsense = neutral
	} else {
		bootstrapFacts.OpenWrt = jsonBytes(openWrtNeutralPolicyFixture(t, scope))
	}
	bootstrap, err := domain.SignDevicePolicyTargetResult(bootstrapFacts, private)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportEnrolledDevicePolicyTargetRegistration(f.ctx, scope, cert, bootstrap); err != nil {
		t.Fatal(err)
	}
	if neutral != nil {
		t.Run("first mesh preparation on an existing public revision", func(t *testing.T) {
			testEnrolledPFFirstMeshPreparation(t, f, target, sourcePolicy, cert, subject, neutral, private)
		})
	}
	intent := domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject, Managed: true,
		Policy: &domain.RoleBindingPolicy{TenantID: scope.TenantID, ResourceID: sourcePolicy, Revision: 1, Digest: digestBytes(policyBody)},
		Management: &domain.RoleBindingManagement{Interface: ref, ConfirmationRevision: confirmed.Revision, Visibility: domain.SubjectIndividual,
			InternetDestinations: templateDeviceScope().InternetDestinations, InternalDestinations: templateDeviceScope().InternalDestinations,
			ManagementDestinations: templateDeviceScope().ManagementDestinations}}
	change := domain.DevicePolicyDeploymentChange{Scope: scope, Binding: intent}
	preparation, err := f.store.StartDevicePolicyPreparation(f.ctx, target, "prepare-enrolled", change, auth)
	if err != nil || preparation.State != "pending" {
		t.Fatalf("enrolled node did not receive a candidate: %+v %v", preparation, err)
	}
	if _, err := f.store.PollEnrolledPolicyPreparation(f.ctx, scope, resource, strings.Repeat("c", 64)); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("wrong mTLS credential could poll: %v", err)
	}
	job, err := f.store.PollEnrolledPolicyPreparation(f.ctx, scope, resource, cert)
	if err != nil || job == nil || job.Admission == nil || job.Admission.CertificateSHA256 != cert {
		t.Fatalf("enrolled policy task did not pin current credential: %v", err)
	}
	proof, err := domain.SignPolicyPreparationResult(*job, jsonBytes(enrolledPreflightFixture(t, *job, neutral, false)), "", private)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportPolicyPreparation(f.ctx, proof); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("static endpoint accepted a dynamic result: %v", err)
	}
	if err := f.store.ReportEnrolledPolicyPreparation(f.ctx, scope, cert, proof); err != nil {
		t.Fatal(err)
	}
	ready, err := f.store.GetDevicePolicyPreparation(f.ctx, target, job.JobID, auth)
	if err != nil || ready.State != "ready" || len(ready.Candidate) == 0 {
		t.Fatalf("signed preflight result is unavailable: %+v %v", ready, err)
	}
	submit := target
	submit.Content = ready.Candidate
	submit.PlanHash, err = f.store.PreviewCompilation(f.ctx, submit)
	if err != nil || submit.PlanHash == "" {
		t.Fatalf("read-only enrolled preview failed: %v", err)
	}
	submit.RequestID, submit.IdempotencyKey, submit.Precondition = "prohibited-execution", "prohibited-execution", controller.CreateIfAbsent
	submit.Digest = digestRequest(submit)
	if _, err := f.store.CommitIntent(f.ctx, submit); !errors.Is(err, controller.ErrPlanRejected) {
		t.Fatalf("read-only enrollment was treated as installation authority: %v", err)
	}
	keys := keysFor(f.root, submit, 0, "")
	current, err := f.primary.Get(f.ctx, keys.current)
	if err != nil || len(current.Kvs) != 0 {
		t.Fatal("enrolled preview created an installable Work")
	}
	prior, err := f.store.enrolledNativePolicyStore(f.ctx, scope, resource, cert, platform, false)
	if err != nil {
		t.Fatal(err)
	}
	replacementDigest, replacementIssue, err := issuer.PrepareCSR(enrollmentTestCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := f.store.RotateEnrolledNodeCertificate(f.ctx, cert, replacementDigest, replacementIssue)
	if err != nil {
		t.Fatal(err)
	}
	newCert := rotated.CurrentCertificate.SHA256()
	if _, err := prior.txn(f.ctx).Then(clientv3.OpGet(keys.current)).Commit(); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("an already-read worker scope survived certificate rotation: %v", err)
	}
	for _, rejected := range []string{cert, newCert} {
		if err := f.store.ReportEnrolledPolicyPreparation(f.ctx, scope, rejected, proof); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
			t.Fatalf("rotated credential adopted an earlier signed task: %v", err)
		}
	}
	expired, err := f.store.GetDevicePolicyPreparation(f.ctx, target, job.JobID, auth)
	if err != nil || expired.State != "expired" || len(expired.Candidate) != 0 {
		t.Fatalf("existing preparation remained usable following rotation: %+v %v", expired, err)
	}
	if _, err := f.store.StartDevicePolicyPreparation(f.ctx, target, "prepare-enrolled-with-new-cert", change, auth); err != nil {
		t.Fatal(err)
	}
	next, err := f.store.PollEnrolledPolicyPreparation(f.ctx, scope, resource, newCert)
	if err != nil || next == nil || next.Admission == nil || next.Admission.CertificateSHA256 != newCert {
		t.Fatalf("new credential could not receive a fresh preparation: %v", err)
	}
	verified, err := domain.SignPolicyPreparationResult(*next, jsonBytes(enrolledPreflightFixture(t, *next, neutral, true)), "", private)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportEnrolledPolicyPreparation(f.ctx, scope, newCert, verified); err != nil {
		t.Fatal(err)
	}
	ready, err = f.store.GetDevicePolicyPreparation(f.ctx, target, next.JobID, auth)
	if err != nil || ready.State != "ready" || len(ready.Candidate) == 0 {
		t.Fatalf("the verified node could not preview: %+v %v", ready, err)
	}
	submit.Content = ready.Candidate
	submit.RequestID, submit.IdempotencyKey = "submit-enrolled-policy", "submit-enrolled-policy"
	submit.PlanHash, err = f.store.PreviewCompilation(f.ctx, submit)
	if err != nil {
		t.Fatal(err)
	}
	submit.Digest = digestRequest(submit)
	work, err := f.store.CommitIntent(f.ctx, submit)
	if err != nil {
		t.Fatalf("verified enrolled policy could not be committed: %v", err)
	}
	if platform == domain.NodeEnrollmentOPNsense {
		for _, check := range []struct {
			address string
			code    string
		}{
			{address: deviceAddress, code: "ownership-conflict"},
			{address: "192.0.2.4/32", code: "native-preparation-required"},
		} {
			source := domain.OPNsensePolicySource{SubjectID: "requested-other-role", InterfaceKey: "lan",
				Device: nativeName, Source: netip.MustParsePrefix(check.address)}
			_, err := f.store.pinMeshNativeTarget(f.ctx, request, scope, source)
			diagnostic, ok := controller.CompilationRejectionDiagnostic(err)
			if !ok || diagnostic.Code != check.code {
				t.Fatalf("source %s: got %v (%+v), want %s", check.address, err, diagnostic, check.code)
			}
		}
	}
	if _, err := f.store.PollEnrolledDevicePolicyInstall(f.ctx, scope, cert, resource, ""); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("old certificate read a native policy assignment: %v", err)
	}
	if _, err := f.store.PollEnrolledDevicePolicyInstall(f.ctx, scope, newCert, sourcePolicy, ""); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("worker reached an unrelated policy resource: %v", err)
	}
	raw, err := f.store.PollEnrolledDevicePolicyInstall(f.ctx, scope, newCert, resource, "")
	if platform == domain.NodeEnrollmentOpenWrt {
		if err != nil {
			t.Fatal(err)
		}
		confirmEnrolledOpenWrtFixture(t, f, scope, submit, newCert, work.WorkID, auth, private, raw)
		return
	}
	var assignment EnrolledOPNsensePolicyAssignment
	if err != nil || json.Unmarshal(raw, &assignment) != nil || assignment.Permit.ReleaseWorkID != work.WorkID ||
		assignment.Artifact.Plan.Policy == nil || !assignment.UnconfirmedInitial || assignment.Receipt != nil {
		t.Fatalf("scoped worker did not receive the issued assignment: %v", err)
	}
	if raw, err := f.store.PollEnrolledDevicePolicyInstall(f.ctx, scope, newCert, resource, "wrong-operation"); err != nil || len(raw) != 0 {
		t.Fatalf("stale operation received an assignment: %v", err)
	}
	install, err := domain.SignOPNsenseInstallation(domain.OPNsenseInstallation{
		SchemaVersion: domain.OPNsenseReceiptVersion, AuthorityID: f.head.AuthorityID, Permit: assignment.Permit,
		RulesDigest: strings.Repeat("1", 64), ManagementDigest: strings.Repeat("2", 64),
	}, private)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordOPNsenseInstallation(f.ctx, install); !errors.Is(err, domain.ErrOPNsenseReceipt) {
		t.Fatalf("static endpoint accepted an enrolled installation: %v", err)
	}
	if err := f.store.RecordEnrolledOPNsenseInstallation(f.ctx, scope, newCert, install); err != nil {
		t.Fatal(err)
	}
	separate := domain.OPNsensePolicySource{SubjectID: "separate-device", InterfaceKey: "lan",
		Device: nativeName, Source: netip.MustParsePrefix("192.0.2.4/32")}
	checks, baseline, err := f.store.pinMeshNativeTargetBasis(f.ctx, request, scope, []domain.OPNsensePolicySource{separate}, nil)
	if err != nil || len(checks) == 0 || baseline == nil ||
		!reflect.DeepEqual(baseline.receipt, install) || !reflect.DeepEqual(baseline.preparation, *assignment.Artifact.Plan.Policy) {
		t.Fatalf("the disjoint source did not pin the exact signed native predecessor: %v", err)
	}
	raw, err = f.store.PollEnrolledDevicePolicyInstall(f.ctx, scope, newCert, resource, assignment.Permit.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	var confirmedAssignment EnrolledOPNsensePolicyAssignment
	if json.Unmarshal(raw, &confirmedAssignment) != nil || confirmedAssignment.Receipt == nil ||
		!reflect.DeepEqual(*confirmedAssignment.Receipt, install) || confirmedAssignment.UnconfirmedInitial {
		t.Fatalf("confirmation did not preserve signed installation receipt")
	}
	readyProof, err := domain.SignOPNsenseReadiness(domain.OPNsenseReadiness{
		SchemaVersion: domain.OPNsenseReadinessVersion, AuthorityID: f.head.AuthorityID, Permit: assignment.Permit,
		ReceiptDigest: digestBytes(jsonBytes(install)), RulesDigest: install.Installation.RulesDigest,
		ManagementDigest: install.Installation.ManagementDigest, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}, private)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordEnrolledOPNsenseReadiness(f.ctx, scope, newCert, readyProof); err != nil {
		t.Fatal(err)
	}
	query, err := controller.NewWorkQueryService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := query.Get(f.ctx, controller.WorkQueryRequest{ActorID: actor, TenantID: scope.TenantID, ResourceID: resource, WorkID: work.WorkID})
	if err != nil || installed.Installation == nil || installed.Installation.Phase != domain.RoutedInstallConfirmed ||
		len(installed.Installation.Nodes) != 1 || installed.Installation.Nodes[0].NativeHealth != domain.RoleBindingHealthFresh {
		t.Fatalf("work did not show the scoped signed installation and readback: %+v %v", installed.Installation, err)
	}
}

func testEnrolledPFFirstMeshPreparation(t *testing.T, f inventoryAuthorityFixture, target controller.AtomicCommit, policyID, cert string,
	subject domain.RoleBindingSubject, neutral *domain.OPNsensePolicyPreparation, key ed25519.PrivateKey,
) {
	t.Helper()
	scope := domain.NodeRecoveryScope{TenantID: subject.TenantID, NodeID: subject.NodeID, NamespaceID: "root"}
	source, exit := neutral.Program.Model.Sources[0], neutral.Program.Model.Egresses[0].Gateway
	source.SubjectID = subject.SubjectID
	probe := domain.OPNsenseMeshProbe{Source: source, ExitKey: exit.InterfaceKey, ExitDevice: exit.Device,
		Gateway: exit.NextHop, Destination: netip.MustParseAddr("203.0.113.90"), Protocol: 6, Port: 80}
	input := domain.OPNsenseMeshPreparation{PolicyResourceID: policyID, PolicyRevision: 1, Probe: &probe}
	var err error
	target.Content, err = compiler.OPNsenseMeshPreparationCandidate(scope, input)
	if err != nil {
		t.Fatal(err)
	}
	assignmentKey := routeStageAssignmentKey(f.root, scope)
	const operation = "first-mesh-on-published-policy"
	start := func() (PolicyPreparationView, error) {
		return f.store.startPolicyPreparation(f.ctx, target, operation, policyPreparationSpec{pf: &input})
	}
	for _, tc := range []struct{ name, key string }{
		{"retired scope", pfScopeRetirementKey(f.root, scope)},
		{"current assignment", assignmentKey},
		{"prior assignment only", routeStageAssignmentHistory(f.root, domain.RouteStageAssignment{Scope: scope, Epoch: f.head.Epoch, Fence: 1})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.primary.Put(f.ctx, tc.key, "existing"); err != nil {
				t.Fatal(err)
			}
			if _, err := start(); !errors.Is(err, controller.ErrRevisionConflict) {
				t.Fatalf("first preparation wrote a job despite %s: %v", tc.name, err)
			}
			if _, err := f.primary.Delete(f.ctx, tc.key); err != nil {
				t.Fatal(err)
			}
		})
	}
	input.WithdrawSources = []domain.OPNsensePolicySource{source}
	if _, err := start(); !errors.Is(err, controller.ErrInvalidRequest) {
		t.Fatalf("first preparation with a withdrawal returned %v", err)
	}
	input.WithdrawSources = nil
	view, err := start()
	if err != nil || view.State != "pending" {
		t.Fatalf("fresh scope could not prepare public revision 1: %+v %v", view, err)
	}
	job, err := f.store.PollEnrolledPolicyPreparation(f.ctx, scope, target.ResourceID, cert)
	if err != nil || job == nil || job.OPNsenseMesh == nil || job.OPNsenseMesh.PolicyRevision != 1 || !job.OPNsenseMesh.IsInitial() {
		t.Fatalf("expected initial mesh job: %+v %v", job, err)
	}
	sealed, program, err := compiler.ProjectInitialOPNsenseMesh(*job)
	if err != nil {
		t.Fatal(err)
	}
	sealed.Program = program
	sealed.NativeCandidateDigest = digestBytes(compiler.RenderOPNsensePolicy(program))
	raw, err := json.Marshal(compiler.OPNsensePolicyCapabilities{SchemaVersion: compiler.OPNsensePolicyCapabilitiesSchema,
		Preparation: sealed, EnrolledExecutionVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := domain.SignPolicyPreparationResult(*job, raw, "", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.primary.Put(f.ctx, assignmentKey, "concurrent assignment"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportEnrolledPolicyPreparation(f.ctx, scope, cert, proof); !errors.Is(err, domain.ErrPolicyPreparation) {
		t.Fatalf("result CAS accepted a concurrent assignment: %v", err)
	}
	if _, err := f.primary.Delete(f.ctx, assignmentKey); err != nil {
		t.Fatal(err)
	}
	if err := f.store.ReportEnrolledPolicyPreparation(f.ctx, scope, cert, proof); err != nil {
		t.Fatalf("the same signed result failed without the injected assignment: %v", err)
	}
}

func enrolledNeutralPFFixture(t *testing.T, ticket domain.DevicePolicyTargetChallenge, address string) *domain.OPNsensePolicyPreparation {
	t.Helper()
	probe, err := compiler.CompileOPNsenseDevicePolicyTargetProbe(ticket, deviceWorkspaceNativeModel(ticket.Scope, address))
	if err != nil {
		t.Fatal(err)
	}
	neutral := deviceWorkspacePFProof(probe).Preparation
	neutral.OriginalRows = []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"><description>switchyard:device-policy:lease</description><sequence>10000</sequence><enabled>0</enabled><action>block</action><quick>1</quick><interface>lan</interface><interfacenot>0</interfacenot><direction>in</direction><ipprotocol>inet</ipprotocol><protocol>any</protocol><source_net>192.0.2.3/32</source_net><source_not>0</source_not><destination_net>any</destination_net><destination_not>0</destination_not><statetype>none</statetype></rule>`}
	var group bytes.Buffer
	encoder := json.NewEncoder(&group)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(neutral.OriginalRows); err != nil {
		t.Fatal(err)
	}
	neutral.GroupBeforeDigest = digestBytes(bytes.TrimSuffix(group.Bytes(), []byte("\n")))
	neutral.ProtectionGroupDigest = neutral.CandidateGroupDigest
	return &neutral
}

func enrolledPreflightFixture(t *testing.T, job domain.PolicyPreparationJob, neutralPF *domain.OPNsensePolicyPreparation, verified bool) any {
	t.Helper()
	projection, err := compiler.DecodeDevicePolicyPreparation(job)
	if err != nil {
		t.Fatal(err)
	}
	if projection.OpenWrt != nil {
		next := projection.OpenWrt
		facts := next.Prior
		rendered, err := compiler.RenderOpenWrtPolicy(next.Candidate.Program)
		if err != nil {
			t.Fatal(err)
		}
		facts.Candidate = next.Candidate
		facts.CandidateDefinitionsDigest = digestBytes(rendered)
		return compiler.OpenWrtPolicyCapabilities{SchemaVersion: compiler.OpenWrtPolicyCapabilitiesSchema,
			Model: next.Model, Preparation: facts, EnrolledExecutionVerified: verified}
	}

	resolved, err := compiler.ResolvePreparationIntent(job)
	if err != nil {
		t.Fatal(err)
	}
	program, err := compiler.CompileOPNsensePolicyProgram(job.Scope.TenantID, resolved.Policy, projection.OPNsense.Model)
	if err != nil {
		t.Fatal(err)
	}
	capability := deviceWorkspacePFProof(program)
	capability.Preparation.OriginalRows, capability.Preparation.GroupBeforeDigest = neutralPF.OriginalRows, neutralPF.GroupBeforeDigest
	capability.EnrolledExecutionVerified = verified
	return capability
}

func confirmEnrolledOpenWrtFixture(t *testing.T, f inventoryAuthorityFixture, scope domain.NodeRecoveryScope,
	request controller.AtomicCommit, certificate, workID string, auth *authorizer.Authorizer, signer ed25519.PrivateKey, raw []byte,
) {
	t.Helper()
	actor, resource := request.ActorID, request.ResourceID
	var assignment EnrolledOpenWrtPolicyAssignment
	if json.Unmarshal(raw, &assignment) != nil || assignment.Permit.ReleaseWorkID != workID ||
		len(assignment.Artifact) == 0 || assignment.Receipt != nil {
		t.Fatal("worker did not receive the current OpenWrt Work assignment")
	}
	p := assignment.Permit
	if next, err := f.store.PollEnrolledDevicePolicyInstall(f.ctx, scope, certificate, resource, p.OperationID); err != nil || !bytes.Equal(raw, next) {
		t.Fatalf("assigned OpenWrt artifact did not survive exact revalidation: %v", err)
	}
	artifact, err := compiler.VerifyScopedOpenWrtPolicyArtifact(assignment.Artifact, scope, p.PlanHash)
	if err != nil || !artifact.Plan.EnrolledExecutionVerified || len(artifact.Plan.Preparation.Candidate.Paths) == 0 {
		t.Fatalf("the runner received no verified policy and route leases: %v", err)
	}
	prepared := artifact.Plan.Preparation
	result := domain.OpenWrtRoutedInstallation{
		SchemaVersion: domain.OpenWrtPolicyReceiptVersion, AuthorityID: f.head.AuthorityID, AuthorityGeneration: f.head.Generation, Permit: p,
		ForwardDigest: strings.Repeat("5", 64), ClassifierDigest: strings.Repeat("6", 64), DefinitionsDigest: prepared.CandidateDefinitionsDigest,
		ForwardJumpDigest: prepared.Expected.JumpDigest, ClassifierJumpDigest: prepared.ClassifierJumpDigest,
		RoutingDigest: prepared.RoutingDigest, ReplyDigest: prepared.RoutingDigest, ManagementDigest: strings.Repeat("7", 64),
	}
	proof, err := domain.SignOpenWrtRoutedInstallation(result, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordOpenWrtRoutedInstallation(f.ctx, proof); !errors.Is(err, domain.ErrOpenWrtRoutedReceipt) {
		t.Fatalf("the standard receipt writer admitted an enrollment signer: %v", err)
	}
	if _, _, err := f.store.pinOpenWrtLocalCheckpoint(f.ctx, request, scope); !errors.Is(err, ErrDevicePolicyTargetOccupied) {
		t.Fatalf("the mesh adopted an unconfirmed local OpenWrt deployment: %v", err)
	}
	if err := f.store.RecordEnrolledOpenWrtRoutedInstallation(f.ctx, scope, certificate, proof); err != nil {
		t.Fatal(err)
	}
	pins, checkpoint, err := f.store.pinOpenWrtLocalCheckpoint(f.ctx, request, scope)
	if err != nil || len(pins) == 0 || checkpoint.proof == nil || *checkpoint.proof != proof ||
		checkpoint.active == nil || !reflect.DeepEqual(*checkpoint.active, prepared.Candidate) {
		t.Fatalf("the mesh did not pin the exact signed active OpenWrt deployment: %v", err)
	}
	signed, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	readback, err := domain.SignOpenWrtPolicyReadiness(domain.OpenWrtPolicyReadiness{
		SchemaVersion: domain.OpenWrtPolicyReadinessVersion, AuthorityID: f.head.AuthorityID, AuthorityGeneration: f.head.Generation,
		Permit: p, ReceiptDigest: digestBytes(signed), ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), Matched: true,
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RecordEnrolledOpenWrtPolicyReadiness(f.ctx, scope, certificate, readback); err != nil {
		t.Fatal(err)
	}
	raw, err = f.store.PollEnrolledDevicePolicyInstall(f.ctx, scope, certificate, resource, "")
	var confirmed EnrolledOpenWrtPolicyAssignment
	if err != nil || json.Unmarshal(raw, &confirmed) != nil || confirmed.Receipt == nil || *confirmed.Receipt != proof || len(confirmed.Artifact) != 0 {
		t.Fatalf("confirmed assignment did not return its exact signed receipt: %v", err)
	}
	query, err := controller.NewWorkQueryService(f.store, auth)
	if err != nil {
		t.Fatal(err)
	}
	work, err := query.Get(f.ctx, controller.WorkQueryRequest{ActorID: actor, TenantID: scope.TenantID, ResourceID: resource, WorkID: workID})
	if err != nil || work.Installation == nil || work.Installation.Phase != domain.RoutedInstallConfirmed ||
		len(work.Installation.Nodes) != 1 || work.Installation.Nodes[0].NativeHealth != domain.RoleBindingHealthFresh {
		t.Fatalf("the Work lost its scoped installation or readback: %+v %v", work.Installation, err)
	}
}
