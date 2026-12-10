//go:build linux

package etcd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func TestPFScopeRetirementSuccessorRequiresBothExactPeerSignatures(t *testing.T) {
	mesh := loadPFContinuationMeshFixture(t)
	f := newInventoryAuthorityFixtureWithSigners(t, mesh.pf.NodeID, 35*time.Second, mesh.peerSigner)
	mesh.publishAndActivate(t, f)
	scope := mesh.peerSigner.Scope
	rows, err := f.primary.Get(f.ctx, routeStageConfirmedKey(f.root, scope))
	if err != nil || len(rows.Kvs) != 1 {
		t.Fatalf("read signed OpenWrt activation: %v", err)
	}
	old, ok := readSignedRouteStage(rows.Kvs[0], f.store.writer.head)
	if !ok {
		t.Fatal("fixture installed no signed OpenWrt activation")
	}
	peers, err := compiler.PFScopeRetirementPeers(mesh.Artifact, mesh.pf, mesh.PlanHash)
	if err != nil || len(peers) != 1 {
		t.Fatalf("retirement projection: %v", err)
	}
	peers[0].Activation = &old
	const id = "retirement-proof-fixture"
	const actor = "rebind-operator"
	_, fence := deviceWorkspaceGrants(t, f, actor, []string{mesh.Inputs.ResourceID})
	request := controller.AtomicCommit{TenantID: mesh.Inputs.TenantID, ResourceID: mesh.Inputs.ResourceID, ExpectedRevision: 1,
		ActorID: actor, AuthorizationFence: fence}
	now := time.Now().UTC()
	work := domain.PFScopeRetirementWork{ID: id, Scope: mesh.pf, Release: old.Receipt.Permit.Assignment.Release,
		RetiredAt: now, PeerCleanup: "pending", Peers: peers}
	marker := pfScopeRetirementMarker{Scope: mesh.pf, Authority: f.store.IdentityAuthority(), AssignmentFence: 2, RetiredFence: 3, WorkID: id, RetiredAt: now}
	encode := func(value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	key := pfScopeRetirementPeerKey(f.root, scope)
	_, err = f.primary.Txn(f.ctx).Then(clientv3.OpPut(key, id),
		clientv3.OpPut(pfScopeRetirementWorkKey(f.root, scope.TenantID, id), encode(work)),
		clientv3.OpPut(pfScopeRetirementKey(f.root, mesh.pf), encode(marker))).Commit()
	if err != nil {
		t.Fatal(err)
	}
	notReady := func() {
		t.Helper()
		if proof, _, err := f.store.pinPFScopeRetirementSuccessor(f.ctx, scope, old); err == nil || proof != nil {
			t.Fatal("accepted incomplete, substituted or forged retirement readback")
		}
		_, err := f.store.readPublishedMeshRetirements(f.ctx, request)
		if diagnostic, ok := controller.CompilationRejectionDiagnostic(err); !ok || diagnostic.Code != compiler.MeshRetirementUnverified {
			t.Fatalf("incomplete proof did not block published path: %v", err)
		}
	}
	notReady()
	active, err := old.Digest()
	if err != nil {
		t.Fatal(err)
	}
	sign := func(workID string, phase domain.PFScopeRetirementPeerPhase, initial, program string, at time.Time, private ed25519.PrivateKey) domain.SignedPFScopeRetirementPeerReadback {
		t.Helper()
		permit := domain.NewPFScopeRetirementPeerPermit(workID, old.Receipt.Permit, phase, active, initial, program, at)
		proof, err := domain.SignPFScopeRetirementPeerReadback(domain.PFScopeRetirementPeerReadback{Permit: permit,
			ObservedAt: at.Add(time.Second).Format(time.RFC3339Nano), DefinitionsDigest: program, ForwardDigest: program,
			ClassifierDigest: program, ForwardJumpDigest: program, ClassifierJumpDigest: program}, private)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	protected := sign(id, domain.PFScopeRetirementProtect, "", peers[0].ProtectionDigest, now, mesh.peerKey)
	if _, err := f.primary.Put(f.ctx, key+"/protection", encode(protected)); err != nil {
		t.Fatal(err)
	}
	notReady()
	for _, variant := range []string{"forged", "other-work", "exact"} {
		private := mesh.peerKey
		workID := id
		switch variant {
		case "forged":
			_, private, err = ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
		case "other-work":
			workID = "unrelated-retirement-work"
		}
		withdrawal := sign(workID, domain.PFScopeRetirementWithdraw, digestBytes([]byte(encode(protected))), peers[0].WithdrawalDigest, now.Add(2*time.Second), private)
		if _, err := f.primary.Put(f.ctx, key+"/withdrawal", encode(withdrawal)); err != nil {
			t.Fatal(err)
		}
		if variant != "exact" {
			notReady()
			if _, err := f.primary.Delete(f.ctx, key+"/withdrawal"); err != nil {
				t.Fatal(err)
			}
			continue
		}
		accepted, pins, err := f.store.pinPFScopeRetirementSuccessor(f.ctx, scope, old)
		if err != nil || accepted == nil || accepted.WorkID != id || len(pins) == 0 {
			t.Fatalf("completed exact work not accepted: %+v %v", accepted, err)
		}
		state, err := f.store.readPublishedMeshRetirements(f.ctx, request)
		if err != nil || len(state.active) != 0 || len(state.withdrawn) != 1 || state.withdrawn[0].work != id {
			t.Fatalf("expected the exact published path to be marked withdrawn: %+v %v", state, err)
		}
		publication, err := f.store.ReadDeviceMeshRelease(f.ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		path := state.withdrawn[0].path
		for name, mutate := range map[string]func(*compiler.MeshRouteInput){
			"ingress": func(p *compiler.MeshRouteInput) { p.OriginIngressPointID = "other" },
			"source":  func(p *compiler.MeshRouteInput) { p.Request.Class.Source.Last = netip.MustParseAddr("192.0.2.123") },
			"peer":    func(p *compiler.MeshRouteInput) { p.Request.Exit.Scope.NamespaceID = "other" },
		} {
			t.Run(name, func(t *testing.T) {
				changed := path
				mutate(&changed)
				if compiler.PFRetirementCoversPublishedPath(changed, publication.Paths, *accepted) {
					t.Fatal("retirement proof covered a different path")
				}
			})
		}
		next := path
		next.Request.SubjectID = "new-role"
		next.Request.Origin.Scope.NodeID = "new-pf"
		if _, err := selectMeshRebind(state.withdrawn, next, ""); err == nil {
			t.Fatal("same-IP replacement was inferred from the new role")
		}
		rebind, err := selectMeshRebind(state.withdrawn, next, compiler.MeshPathIdentity(path))
		if err != nil || rebind.RetirementWork != id {
			t.Fatalf("explicit replacement of the same-IP role did not bind exact Work: %+v %v", rebind, err)
		}
		verifyMeshRebindDraftCAS(t, f, request, mesh.Intent.Content, path, next, rebind.Replaces)
		other := scope
		other.NamespaceID = "unrelated"
		if err := accepted.Verify(id, other, old, mesh.peerSigner); err == nil {
			t.Fatal("another scope borrowed the retirement proof")
		}
		if proof, _, err := f.store.pinPFScopeRetirementSuccessor(f.ctx, other, old); err != nil || proof != nil {
			t.Fatalf("another scope supplied a retirement successor: %+v %v", proof, err)
		}
		substituted := old.Receipt
		substituted.Permit.Assignment.Release.InputGeneration++
		otherRelease, err := domain.SignRouteStageReceipt(substituted, mesh.peerKey)
		if err != nil {
			t.Fatal(err)
		}
		if proof, _, err := f.store.pinPFScopeRetirementSuccessor(f.ctx, scope, otherRelease); err == nil || proof != nil {
			t.Fatal("another signed input generation borrowed the retirement proof")
		}
		if _, err := f.primary.Delete(f.ctx, key+"/protection"); err != nil {
			t.Fatal(err)
		}
		stale, err := f.primary.Txn(f.ctx).If(state.pins...).Then(clientv3.OpGet(key)).Commit()
		if err != nil || stale.Succeeded {
			t.Fatalf("CAS accepted a proof changed after preparation: %+v %v", stale, err)
		}
		notReady()
	}
}

func verifyMeshRebindDraftCAS(t *testing.T, f inventoryAuthorityFixture, req controller.AtomicCommit, intent []byte,
	oldPath, nextPath compiler.MeshRouteInput, replaced string,
) {
	t.Helper()
	key := policyPackageMetadataKey(f.root, req.TenantID, req.ResourceID)
	draft := policyPackageStorage{UpdatedBy: req.ActorID, Record: domain.PolicyPackageRecord{
		TenantID: req.TenantID, ResourceID: req.ResourceID, Name: "Retirement fixture", Revision: 1,
		Draft: intent, DraftDigest: digestBytes(intent),
	}}
	raw, err := json.Marshal(draft)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.primary.Put(f.ctx, key, string(raw)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.PrepareMeshPathSelection(f.ctx, req, oldPath, replaced); !errors.Is(err, controller.ErrPlanRejected) {
		t.Fatalf("old role was accepted as its own replacement: %v", err)
	}
	_, resolved, err := f.store.PrepareMeshPathSelection(f.ctx, req, nextPath, replaced)
	if err != nil || resolved == nil {
		t.Fatalf("explicit replacement could not prepare the same-IP draft: %+v %v", resolved, err)
	}
	nextPath.Rebind = resolved
	paths := []compiler.MeshRouteInput{nextPath}
	req.Content = intent
	pins, err := f.store.meshRebindGuards(f.ctx, req, paths, true)
	if err != nil {
		t.Fatal(err)
	}
	req.Content = append(bytes.Clone(intent), ' ')
	if _, err := f.store.meshRebindGuards(f.ctx, req, paths, true); !errors.Is(err, controller.ErrRevisionConflict) {
		t.Fatalf("publication used bytes other than its pinned draft: %v", err)
	}
	req.Content = intent
	if _, err := f.primary.Put(f.ctx, key, string(raw)); err != nil {
		t.Fatal(err)
	}
	result, err := f.primary.Txn(f.ctx).If(pins...).Then(clientv3.OpGet(key)).Commit()
	if err != nil || result.Succeeded {
		t.Fatalf("CAS accepted a draft rewritten after preparation: %+v %v", result, err)
	}
	if _, err := f.store.meshRebindGuards(f.ctx, req, paths, true); !errors.Is(err, controller.ErrRevisionConflict) {
		t.Fatalf("publication refreshed the pinned draft generation implicitly: %v", err)
	}
}

func TestPFScopeRetirementPeerSelection(t *testing.T) {
	mesh := loadPFContinuationMeshFixture(t)
	peers, err := compiler.PFScopeRetirementPeers(mesh.Artifact, mesh.pf, mesh.PlanHash)
	if err != nil || len(peers) != 1 || peers[0].Scope != mesh.peerSigner.Scope || len(peers[0].Sources) == 0 {
		t.Fatalf("the verified public release should name only the affected OpenWrt terminal: %+v %v", peers, err)
	}
	if _, err := compiler.PFScopeRetirementPeers(mesh.Artifact, mesh.peerSigner.Scope, mesh.PlanHash); err == nil {
		t.Fatal("an OpenWrt scope should not be admitted as a retired PF origin")
	}
	if _, err := compiler.PFScopeRetirementPeers(mesh.Artifact, mesh.pf, strings.Repeat("a", 64)); err == nil {
		t.Fatal("plan hash substitution accepted")
	}
	peer := peers[0]
	scope := stageProjectionScope(peer.Scope, "openwrt")
	projection, err := compiler.ProjectStagedRouteNodeArtifact(mesh.Artifact, peer.Scope.TenantID, scope, mesh.PlanHash)
	if err != nil {
		t.Fatal(err)
	}
	artifact, _, err := compiler.VerifyStagedRouteNodeArtifact(projection, peer.Scope.TenantID, scope, domain.ActivateIngress, mesh.PlanHash)
	if err != nil || artifact.OpenWrt == nil {
		t.Fatalf("verify the current OpenWrt program: %v", err)
	}
	wants, err := compiler.ProjectOpenWrtPFRetirement(*artifact.OpenWrt, peer)
	if err != nil || !reflect.DeepEqual(wants.Protection, artifact.OpenWrt.Preparation.Candidate) ||
		!reflect.DeepEqual(wants.Withdrawal.Program.Routing.ManagedSources, wants.Protection.Program.Routing.ManagedSources) {
		t.Fatalf("invalid withdrawal or protection candidate: %v", err)
	}
	for _, check := range []struct {
		program domain.OpenWrtPolicyCandidate
		digest  string
	}{{wants.Protection, peer.ProtectionDigest}, {wants.Withdrawal, peer.WithdrawalDigest}} {
		fragment, err := compiler.RenderOpenWrtPFRetirement(check.program, wants.Sources)
		if err != nil || digestBytes(fragment) != check.digest || !bytes.Contains(fragment, []byte(":retirement:")) {
			t.Fatalf("the Work digest did not bind the native protection: %v", err)
		}
	}
	altered := peer
	altered.Sources = append([]domain.LinuxForwardBlock(nil), peer.Sources...)
	altered.Sources[0].Interface = "not-the-proved-interface"
	if _, err := compiler.ProjectOpenWrtPFRetirement(*artifact.OpenWrt, altered); err == nil {
		t.Fatal("retirement accepted another attachment")
	}
}

func TestRebindDeploymentScopesExcludeOnlyHistoricalRetirementProof(t *testing.T) {
	const tenant = "tenant"
	oldPF := domain.NodeRecoveryScope{TenantID: tenant, NodeID: "retired-pf", NamespaceID: "root"}
	newPF := domain.NodeRecoveryScope{TenantID: tenant, NodeID: "new-pf", NamespaceID: "root"}
	peer := domain.NodeRecoveryScope{TenantID: tenant, NodeID: "peer", NamespaceID: "root"}
	for _, tc := range []struct {
		name   string
		schema string
		native string
		hasOld bool
	}{
		{"historical retired PF", compiler.MixedRoutePlanSchemaV3, "", false},
		{"actual retired PF target", compiler.MixedRoutePlanSchemaV3, `,{"nodeId":"retired-pf","namespaceId":"root"}`, true},
		{"other schemas keep existing scan", compiler.MixedRoutePlanSchemaV2, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"schemaVersion":"` + tc.schema + `","openWrt":[{"model":{"nodeId":"peer","namespaceId":"root"},
				"pfRetirement":{"retired":{"nodeId":"retired-pf","namespaceId":"root"}}}],
				"opnsense":[{"nodeId":"new-pf","namespaceId":"root"}` + tc.native + `]}`)
			scopes, err := releaseTargetScopes(raw, tenant)
			if err != nil || !scopes[newPF] || !scopes[peer] || scopes[oldPF] != tc.hasOld {
				t.Fatalf("unexpected execution scopes: %+v, %v", scopes, err)
			}
		})
	}
}

func TestPFScopeRetirementAtomicStoreAndRecoveryFence(t *testing.T) {
	f := newInventoryAuthorityFixture(t)
	const actor = "retirement-admin"
	tenant := f.scope.TenantID
	_, authorization := deviceWorkspaceGrants(t, f, actor, []string{tenant})
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spec := domain.NodeEnrollmentSpec{TenantID: tenant, Alias: "Retiring PF", NamespaceID: "root", Platform: domain.NodeEnrollmentOPNsense, OperationID: "retiring-pf"}
	credential := strings.Repeat("a", 64)
	created, _, err := f.store.CreateNodeEnrollment(f.ctx, actor, authorization, spec, credential)
	if err != nil {
		t.Fatal(err)
	}
	csr, issue, err := newEnrollmentTestIssuer(t).PrepareCSR(enrollmentTestCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	registered, err := f.store.RedeemNodeEnrollment(f.ctx, tenant, created.ID, credential, spec.Platform, base64.RawURLEncoding.EncodeToString(pub), csr, issue)
	if err != nil {
		t.Fatal(err)
	}
	scope := registered.Scope
	cert := registered.CurrentCertificate.SHA256()
	manage := domain.AuthUseRequest{TenantID: tenant, ResourceID: tenant, ActorID: actor, Operation: domain.AuthOperationTenantManage}
	if err := f.store.CheckDevicePolicyScopeRetirement(f.ctx, scope, manage, authorization); err != nil {
		t.Fatalf("active scope reported as retired: %v", err)
	}
	if _, err := f.store.LookupEnrolledNodeCertificate(f.ctx, cert); err != nil {
		t.Fatal(err)
	}
	if preview, _, err := f.store.PreviewPFScopeRetirement(f.ctx, scope, actor, authorization); err != nil ||
		preview.PlanDigest != "" || len(preview.Blockers) != 1 || preview.Blockers[0].Reason != "no-expired-unresolved-activation" {
		t.Fatalf("retirement preview admitted a node without a claimed activation: %+v %v", preview, err)
	}
	enrollmentKey := nodeEnrollmentKey(f.root, tenant, created.ID)
	enrollment, err := f.primary.Get(f.ctx, enrollmentKey)
	if err != nil || len(enrollment.Kvs) != 1 {
		t.Fatalf("read enrolled node: %v", err)
	}
	// Exercise the storage transaction separately from the proof validator.
	// The candidate state is pinned as it would be after verification.
	planDigest := strings.Repeat("c", 64)
	markerKey := pfScopeRetirementKey(f.root, scope)
	watermarkKey := routeStageConfirmedKey(f.root, scope)
	if _, err := f.primary.Put(f.ctx, watermarkKey, "original-signed-watermark"); err != nil {
		t.Fatal(err)
	}
	watermark, err := f.primary.Get(f.ctx, watermarkKey)
	if err != nil || len(watermark.Kvs) != 1 {
		t.Fatalf("read watermark: %v", err)
	}
	_, _, conditions, err := f.store.nodeEnrollmentAuthorization(authorization, tenant, actor)
	if err != nil {
		t.Fatal(err)
	}
	state := pfScopeRetirementState{
		enrollment: registered,
		assignment: domain.RouteStageAssignment{Scope: scope, Fence: 2, Release: domain.RouteStageRelease{
			ResourceID: "policy", WorkID: makeWorkID(tenant, "mesh"), Revision: 1, InputGeneration: 1,
			PlanHash: planDigest, ArtifactDigest: strings.Repeat("d", 64),
		}},
		peers: []domain.PFScopeRetirementPeer{{Scope: f.scope.NodeRecoveryScope}},
		checks: append(conditions, recordCondition(enrollmentKey, enrollment.Kvs[0]),
			recordCondition(markerKey, nil), recordCondition(watermarkKey, watermark.Kvs[0])),
	}
	request := domain.PFScopeRetirementRequest{
		NodeRetirementRequest: domain.NodeRetirementRequest{Scope: scope, PlanDigest: planDigest, OperationID: "retire-pf"},
		ConfirmationName:      domain.PFScopeRetirementName(scope),
		Isolation:             domain.PFIsolationDeclaration{Method: "powered-off", Location: "test hypervisor", IsolatedAt: time.Now().UTC()},
	}
	var contenders [2]struct {
		work domain.PFScopeRetirementWork
		ok   bool
		err  error
	}
	var done sync.WaitGroup
	start := make(chan struct{})
	for i := range contenders {
		replica := *f.store
		done.Go(func() {
			<-start
			contenders[i].work, contenders[i].ok, contenders[i].err = replica.writePFScopeRetirement(f.ctx, request, actor, state)
		})
	}
	close(start)
	done.Wait()
	if contenders[0].err != nil || contenders[1].err != nil || contenders[0].ok == contenders[1].ok {
		t.Fatalf("retirement CAS did not select one replica: %+v", contenders)
	}
	work, err := f.store.RetirePFScope(f.ctx, request, actor, authorization)
	if err != nil || work.Release != state.assignment.Release || work.PeerCleanup != "pending" || work.ID != contenders[0].work.ID {
		t.Fatalf("lost ACK did not return the original Work: %+v %v", work, err)
	}
	altered := request
	altered.Isolation.Location = "different rack"
	if _, err := f.store.RetirePFScope(f.ctx, altered, actor, authorization); !errors.Is(err, domain.ErrNodeRetirementChanged) {
		t.Fatalf("changed declaration could replay the Work: %v", err)
	}
	altered.ConfirmationName = "wrong scope"
	if _, err := f.store.RetirePFScope(f.ctx, altered, actor, authorization); !errors.Is(err, controller.ErrInvalidRequest) {
		t.Fatalf("incorrect scope confirmation returned %v", err)
	}
	if _, err := f.store.LookupEnrolledNodeCertificate(f.ctx, cert); !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
		t.Fatalf("retired certificate remained admitted: %v", err)
	}
	if _, err := f.store.pinRouteStageAssignment(f.ctx, state.assignment); !errors.Is(err, domain.ErrPFContinuationScopeRetired) {
		t.Fatalf("retired scope can still obtain a stage assignment: %v", err)
	}
	err = f.store.CheckDevicePolicyScopeRetirement(f.ctx, scope, manage, authorization)
	if diagnostic, ok := controller.CompilationRejectionDiagnostic(err); !ok || diagnostic.Code != string(domain.ErrPFContinuationScopeRetired) {
		t.Fatalf("retired scope did not expose the device policy guidance: %v", err)
	}
	other := scope
	other.NamespaceID = "unrelated"
	if err := f.store.CheckDevicePolicyScopeRetirement(f.ctx, other, manage, authorization); err != nil {
		t.Fatalf("retirement guidance escaped its exact scope: %v", err)
	}
	stale := authorization
	stale.FenceRevision++
	if err := f.store.CheckDevicePolicyScopeRetirement(f.ctx, scope, manage, stale); !errors.Is(err, controller.ErrAuthorizationChanged) {
		t.Fatalf("stale authorization can query retirement: %v", err)
	}
	persisted, err := f.primary.Txn(f.ctx).Then(clientv3.OpGet(markerKey), clientv3.OpGet(enrollmentKey),
		clientv3.OpGet(pfScopeRetirementWorkKey(f.root, tenant, work.ID)), clientv3.OpGet(watermarkKey)).Commit()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := transactionReads(persisted.Responses, 4)
	if err != nil || rows[0] == nil || rows[1] == nil || rows[2] == nil || rows[0].ModRevision != rows[1].ModRevision ||
		rows[0].ModRevision != rows[2].ModRevision || !sameDurableAssignment(watermark.Kvs[0], rows[3]) {
		t.Fatalf("the CAS changed an existing watermark or wrote incomplete retirement: %v", err)
	}
	stored, err := readPFScopeRetirementMarker(rows[0], f.root, f.store.IdentityAuthority())
	if err != nil || stored.RetiredFence != 3 {
		t.Fatalf("retirement fence: %+v %v", stored, err)
	}
	maintenance, err := LoadWriterMaintenance(f.ctx, f.authority, f.headKey, f.authorityID, f.head.AuthorityID, f.head.Epoch, Timeouts{})
	if err != nil || maintenance.Enter(f.ctx, f.primary, f.root) != nil {
		t.Fatalf("cannot enter recovery maintenance: %v", err)
	}
	maintenance, err = LoadWriterMaintenance(f.ctx, f.authority, f.headKey, f.authorityID, f.head.AuthorityID, f.head.Epoch, Timeouts{})
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := maintenance.CaptureCheckpoint(f.ctx, f.primary, f.root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := maintenance.routeRecoverySources(f.ctx, f.primary, checkpoint); !errors.Is(err, ErrNodeRecoveryMissing) {
		t.Fatalf("signed source recovery skipped a retired scope: %v", err)
	}
	retained, err := f.primary.Get(f.ctx, markerKey)
	if err != nil || len(retained.Kvs) != 1 || !sameDurableAssignment(rows[0], retained.Kvs[0]) {
		t.Fatalf("maintenance or recovery changed the retirement marker: %v", err)
	}
}
