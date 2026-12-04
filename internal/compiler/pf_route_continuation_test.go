package compiler

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestPFContinuationProvesRetainedMesh(t *testing.T) {
	public, hash := testMixedV3BindsOpenWrtTerminal(t, mixedApplianceFixtureOptions{
		pfOrigin: true, proposedPF: true, scopedSubject: true, direct: true, dns: true, enrolledPF: true,
	})
	base, err := verifyMixedRouteArtifactV2(public, "tenant", hash)
	if err != nil || len(base.OPNsense) != 1 || len(base.OpenWrt) != 1 {
		t.Fatal("a verified PF and OpenWrt release is required", err)
	}
	stages, err := StagedRouteReleaseActivations(public, "tenant", hash)
	if err != nil || len(stages) != 2 {
		t.Fatal("the original stage graph is invalid", err)
	}
	pfScope := StagedRouteScope{RouteScope: base.OPNsense[0].Native.scope(), Platform: RoutePlatformOPNsense}
	node := domain.NodeRecoveryScope{TenantID: "tenant", NodeID: pfScope.NodeID, NamespaceID: pfScope.NamespaceID}
	baseProjection, err := ProjectStagedRouteNodeArtifact(public, "tenant", pfScope, hash)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	release := domain.RouteStageRelease{ResourceID: "mesh-policy", Revision: 1, InputGeneration: 1,
		WorkID: "work-" + strings.Repeat("a", 64), PlanHash: hash, ArtifactDigest: policyDigest(public)}
	prior := domain.RouteStageAssignment{Scope: node, Platform: "opnsense", AuthorityID: "authority", Epoch: "epoch",
		AuthorityGeneration: 1, Fence: 1, Release: release, ProjectedArtifactDigest: policyDigest(baseProjection)}
	pf, remote := stages[0], stages[1]
	if pf.Scope != pfScope {
		pf, remote = remote, pf
	}
	_, pfOperation, err := VerifyStagedRouteNodeArtifact(baseProjection, "tenant", pf.Scope, domain.ActivateIngress, hash)
	if err != nil {
		t.Fatal(err)
	}
	activation := retainedActivation(t, prior, pfOperation, at)
	peerAssignment := prior
	peerAssignment.Scope = remote.Identity("tenant").Scope
	peerAssignment.Platform = "openwrt"
	remoteProjection, err := ProjectStagedRouteNodeArtifact(public, "tenant", remote.Scope, hash)
	if err != nil {
		t.Fatal(err)
	}
	peerAssignment.ProjectedArtifactDigest = policyDigest(remoteProjection)
	_, remoteOperation, err := VerifyStagedRouteNodeArtifact(remoteProjection, "tenant", remote.Scope, domain.ActivateIngress, hash)
	if err != nil {
		t.Fatal(err)
	}
	peers := []RetainedStageActivation{retainedActivation(t, peerAssignment, remoteOperation, at)}
	mesh := base.OPNsense[0].Native.Policy.Program
	model := mesh.Model
	localSource := model.Sources[0]
	localSource.SubjectID = "local-device"
	localSource.Source = netip.MustParsePrefix("192.0.2.120/32")
	model.Sources, model.Egresses = []domain.OPNsensePolicySource{localSource}, nil
	local, err := CompileOPNsensePolicyProgram("tenant", domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}, model)
	if err != nil {
		t.Fatal(err)
	}
	candidate := PFContinuationProjection{SchemaVersion: PFContinuationProjectionVersion,
		Paths: base.IR.Mesh, PublicSteps: base.Steps, Plan: base.OPNsense[0], LocalProgram: &local}
	prep := *candidate.Plan.Native.Policy
	candidate.Plan.Native.Policy = &prep
	prep.ContinuationProtection, err = BindPFContinuationProtection(mesh, nil, candidate.LocalProgram)
	if err != nil {
		t.Fatal(err)
	}
	prep.Program, err = ComposePFLocalProgram(mesh, candidate.LocalProgram)
	if err != nil {
		t.Fatal(err)
	}
	prep.GroupBeforeDigest = base.OPNsense[0].Native.Policy.CandidateGroupDigest
	prep.TransitionGroupDigest = strings.Repeat("e", 64)
	dns := *prep.DNS
	dns.Previous = mesh.DNS
	dns.Native.CurrentIncludeSHA256 = dns.Native.CandidateIncludeSHA256
	prep.DNS = &dns
	candidate.Plan.PreparedPaths = slices.Clone(candidate.Plan.PreparedPaths)
	rebindPreparedPath(&candidate)

	next := prior
	next.Fence, next.ExpectedRevision = 2, release.Revision
	next.PredecessorDigest, _ = activation.Receipt.Digest()
	next.PFContinuation = domain.PFRouteContinuation{InputGeneration: 2, LocalRelease: domain.RouteStageRelease{
		ResourceID: domain.EnrolledPolicyTargetResourceID(node), Revision: 1, InputGeneration: 2,
		WorkID: "work-" + strings.Repeat("b", 64), PlanHash: strings.Repeat("c", 64), ArtifactDigest: strings.Repeat("d", 64),
	}}
	bind := func(a domain.RouteStageAssignment, projection PFContinuationProjection) domain.RouteStageAssignment {
		raw, err := json.Marshal(projection)
		if err != nil {
			t.Fatal(err)
		}
		a.ProjectedArtifactDigest, a.PFContinuation.PlanHash, a.PFContinuation.RetainedMeshDigest = PFContinuationDigests(raw, a.Release, node)
		return a
	}
	next = bind(next, candidate)
	now := at.Add(time.Second)
	evidence := PFContinuationEvidence{Capability: retainedCapability(t, prior, at), ActiveProjection: baseProjection,
		Active: activation, Peers: peers}
	raw, err := CompilePFContinuation(public, candidate, next, evidence, now)
	if err != nil {
		t.Fatal("the disjoint local program must retain the complete mesh slice", err)
	}

	t.Run("rebuild from signed native preparation", func(t *testing.T) {
		preflight := PFContinuationPreflight{Predecessor: activation.Receipt, PriorArtifact: baseProjection}
		planned, err := PFContinuationProjectionFor(public, next, preflight, &local, prep)
		if err != nil || !reflect.DeepEqual(planned, candidate) {
			t.Fatalf("the native preparation did not project to the canonical continuation: %v", err)
		}
		preflight.PriorArtifact = raw
		if _, _, err := PFContinuationDraft(node, preflight, &local); !errors.Is(err, domain.ErrPFContinuationInactive) {
			t.Fatalf("a different projection replaced the signed predecessor: %v", err)
		}
	})

	for _, test := range []struct {
		name   string
		mutate func(*PFContinuationProjection)
	}{
		{"mesh source", func(p *PFContinuationProjection) {
			p.Plan.Native.Policy.Program.Model.Sources[0].Source = netip.MustParsePrefix("192.0.2.121/32")
		}},
		{"rule order", func(p *PFContinuationProjection) {
			rules := p.Plan.Native.Policy.Program.Rules
			rules[0], rules[1] = rules[1], rules[0]
		}},
		{"lease", func(p *PFContinuationProjection) { p.Plan.Native.Policy.Program.Model.Lease.Sequence++ }},
		{"forward path", func(p *PFContinuationProjection) { p.Paths[0].ForwardNative[0].Egress = "another-device" }},
		{"return path", func(p *PFContinuationProjection) { p.Paths[0].ReturnNative[0].Ingress = "another-device" }},
		{"prepared path", func(p *PFContinuationProjection) { p.Plan.PreparedPaths[0].DestinationPort++ }},
		{"DNS", func(p *PFContinuationProjection) { p.Plan.Native.Policy.Program.DNS.Groups[0].Version.Revision++ }},
		{"dependency graph", func(p *PFContinuationProjection) {
			for i := range p.PublicSteps {
				if len(p.PublicSteps[i].Prerequisites) > 0 {
					p.PublicSteps[i].Prerequisites = nil
					return
				}
			}
			t.Fatal("the fixture graph has no dependency")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var changed PFContinuationProjection
			if err := json.Unmarshal(raw, &changed); err != nil {
				t.Fatal(err)
			}
			test.mutate(&changed)
			// Recompute dependent preparation and assignment digests: a rejection
			// must not be explained solely by a stale hash on the mutated input.
			rebindPreparedPath(&changed)
			if _, err := CompilePFContinuation(public, changed, bind(next, changed), evidence, now); !errors.Is(err, domain.ErrPFRetainedMeshChanged) {
				t.Fatalf("changed mesh facts reached the compiler: %v", err)
			}
		})
	}
	t.Run("legacy agent capability", func(t *testing.T) {
		legacy := evidence
		legacy.Capability = domain.SignedInventoryObservation{}
		if _, err := CompilePFContinuation(public, candidate, next, legacy, now); !errors.Is(err, domain.ErrPFContinuationCapability) {
			t.Fatalf("a continuation was built without a signed declaration: %v", err)
		}
	})
	t.Run("pending PF projection", func(t *testing.T) {
		pending := evidence
		pending.ActiveProjection = raw
		if _, err := CompilePFContinuation(public, candidate, next, pending, now); !errors.Is(err, domain.ErrPFContinuationInactive) {
			t.Fatalf("the unsigned candidate substituted for the installed predecessor: %v", err)
		}
	})
	t.Run("inconsistent peer ready", func(t *testing.T) {
		changed := slices.Clone(peers)
		changed[0].Ready.AttemptFence++
		withPeer := evidence
		withPeer.Peers = changed
		if _, err := CompilePFContinuation(public, candidate, next, withPeer, now); !errors.Is(err, domain.ErrPFRetainedPeerNotReady) {
			t.Fatalf("mismatched peer readiness accepted: %v", err)
		}
	})
	t.Run("different public release", func(t *testing.T) {
		a := peerAssignment
		a.Release.WorkID = "work-" + strings.Repeat("e", 64)
		changed := []RetainedStageActivation{retainedActivation(t, a, remoteOperation, at)}
		withPeer := evidence
		withPeer.Peers = changed
		if _, err := CompilePFContinuation(public, candidate, next, withPeer, now); !errors.Is(err, domain.ErrPFRetainedPeerNotReady) {
			t.Fatalf("another publication's signed peer readiness accepted: %v", err)
		}
	})

	t.Run("only a scoped staged permit executes the compiled projection", func(t *testing.T) {
		operation, err := PFContinuationOperation(candidate, domain.ActivateIngress)
		if err != nil || len(operation.Prerequisites) != 3 {
			t.Fatalf("PF activation must depend on its exact three local stages: %v", err)
		}
		proof := retainedActivation(t, next, operation, at)
		permit := proof.Receipt.Receipt.Permit
		if _, _, err := VerifyPFContinuationStage(raw, permit, now); err != nil {
			t.Fatal(err)
		}
		projected, observed, err := VerifyAssignedStagedRoutePermit(raw, permit, now)
		if err != nil || projected.OPNsense == nil || !reflect.DeepEqual(*projected.OPNsense, candidate.Plan) ||
			!reflect.DeepEqual(observed, operation) {
			t.Fatalf("native stage did not receive the exact scoped plan: %v", err)
		}
		changed := permit
		changed.Prerequisites = slices.Clone(permit.Prerequisites)
		changed.Prerequisites[0].Identity.ProgramDigest = strings.Repeat("b", 64)
		if _, _, err := VerifyPFContinuationStage(raw, changed, now); err == nil {
			t.Fatal("the wrong local prerequisite authorized execution")
		}
		if _, _, err := VerifyStagedRoutePermit(raw, permit, now); err == nil {
			t.Fatal("a scoped PF artifact was accepted by the legacy verifier")
		}
	})

	t.Run("local unbind retains mesh", func(t *testing.T) {
		pfOperation, err := PFContinuationOperation(candidate, domain.ActivateIngress)
		if err != nil {
			t.Fatal(err)
		}
		newProof := retainedActivation(t, next, pfOperation, at)
		third := next
		third.Fence, third.PFContinuation.InputGeneration = 3, 3
		third.PFContinuation.LocalRelease.Revision++
		third.PFContinuation.LocalRelease.WorkID = "work-" + strings.Repeat("f", 64)
		third.PredecessorDigest, _ = newProof.Receipt.Digest()
		after := candidate
		after.Plan.Native.Policy = new(domain.OPNsensePolicyPreparation)
		*after.Plan.Native.Policy = *candidate.Plan.Native.Policy
		after.Plan.Native.Policy.GroupBeforeDigest = candidate.Plan.Native.Policy.CandidateGroupDigest
		after.Plan.Native.Policy.Program = mesh
		after.LocalProgram = nil
		after.Plan.Native.Policy.ContinuationProtection, err = BindPFContinuationProtection(mesh, candidate.LocalProgram, nil)
		if err != nil {
			t.Fatal(err)
		}
		after.Plan.PreparedPaths = slices.Clone(after.Plan.PreparedPaths)
		rebindPreparedPath(&after)
		updated := evidence
		updated.ActiveProjection, updated.Active = raw, newProof
		if _, err := CompilePFContinuation(public, after, bind(third, after), updated, now); err != nil {
			t.Fatal("local unbind should retain all signed mesh facts", err)
		}
	})
}

func rebindPreparedPath(candidate *PFContinuationProjection) {
	p := candidate.Plan.Native.Policy
	p.NativeCandidateDigest = policyDigest(RenderOPNsensePolicy(p.Program))
	digest := p.Digest()
	for i := range candidate.Plan.PreparedPaths {
		candidate.Plan.PreparedPaths[i].PreparationDigest = digest
	}
}

func retainedActivation(t *testing.T, a domain.RouteStageAssignment, operation StagedRouteOperation, at time.Time) RetainedStageActivation {
	t.Helper()
	seed := sha256.Sum256([]byte(a.Scope.NodeID))
	key := ed25519.NewKeyFromSeed(seed[:])
	signer := domain.NodeRecoverySigner{Scope: a.Scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
	target := operation.Local.Identity(a.Scope.TenantID)
	var pins []domain.RouteStagePin
	for _, step := range operation.Prerequisites {
		id := step.Identity(a.Scope.TenantID)
		fence := uint64(1)
		if id.Scope == a.Scope {
			fence = a.Fence
		}
		pins = append(pins, domain.RouteStagePin{Identity: id, AssignmentFence: fence, AttemptFence: 1, ReadyRevision: 1,
			ReceiptDigest: strings.Repeat("c", 64)})
	}
	permit := domain.RouteStagePermit{SchemaVersion: domain.RouteStagePermitVersion, Assignment: a, Target: target, Prerequisites: pins,
		AttemptFence: 1, OperationID: "activate-" + a.Scope.NodeID,
		IssuedAt: at.Add(-time.Second).Format(time.RFC3339Nano), ExpiresAt: at.Add(22 * time.Second).Format(time.RFC3339Nano)}
	receipt, err := domain.SignRouteStageReceipt(domain.RouteStageReceipt{SchemaVersion: domain.RouteStageReceiptVersion,
		Permit: permit, ObservedAt: at.Format(time.RFC3339Nano), ObservationDigest: strings.Repeat("f", 64),
		JournalDigest: strings.Repeat("e", 64)}, key)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := receipt.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return RetainedStageActivation{Receipt: receipt, Signer: signer, Ready: domain.RouteStagePin{
		Identity: target, AssignmentFence: a.Fence, AttemptFence: permit.AttemptFence, ReceiptDigest: digest, ReadyRevision: 1,
	}}
}

func retainedCapability(t *testing.T, a domain.RouteStageAssignment, at time.Time) domain.SignedInventoryObservation {
	t.Helper()
	o := domain.InventoryObservation{SchemaVersion: domain.InventoryObservationVersion, AuthorityID: a.AuthorityID,
		AuthorityEpoch: a.Epoch, AuthorityGeneration: a.AuthorityGeneration,
		Scope:  domain.InventoryObservationScope{NodeRecoveryScope: a.Scope, IngressPointID: "lan"},
		Source: domain.InventorySource{Kind: domain.InventoryOPNsenseConfigd, NativeKey: "root"},
		BootID: "2b7fb0af-85df-419d-83b9-75ff4f104084", Sequence: 1, ObservedAt: at.Format(time.RFC3339Nano),
		Snapshot: domain.InventorySnapshot{Complete: true, Visibility: domain.SubjectVisibilityUnknown,
			Interfaces: []domain.InventoryInterface{}, PFContinuationVersion: domain.PFRouteContinuationVersion}}
	var err error
	o.SnapshotHash, err = o.Snapshot.Hash()
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte(a.Scope.NodeID))
	signed, err := domain.SignInventoryObservation(o, ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
