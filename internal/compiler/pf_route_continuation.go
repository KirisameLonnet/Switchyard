package compiler

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	"switchyard/internal/domain"
)

const PFContinuationProjectionVersion = "switchyard.pf-continuation-projection.v1"

// PFContinuationProjection carries the new PF program and the immutable
// public mesh facts against which the retained slice is checked. LocalProgram
// is the scoped device-policy input; its installation is only proven later
// by a staged activation, never by a standalone installation receipt.
type PFContinuationProjection struct {
	SchemaVersion string                        `json:"schemaVersion"`
	Paths         []MeshPathPin                 `json:"paths"`
	PublicSteps   []domain.NativePlanStep       `json:"publicSteps"`
	Plan          OPNsenseStagedPlan            `json:"plan"`
	LocalProgram  *domain.OPNsensePolicyProgram `json:"localProgram,omitempty"`
}

type RetainedStageActivation struct {
	Ready       domain.RouteStagePin
	Receipt     domain.SignedRouteStageReceipt
	Observation *domain.SignedRouteStageObservation
	Signer      domain.NodeRecoverySigner
}

// PFContinuationEvidence is the current signed basis for a scoped change.
// The caller obtains the active and ready records from the authority and
// compares those exact records again in the publication transaction.
type PFContinuationEvidence struct {
	Capability       domain.SignedInventoryObservation
	ActiveProjection []byte
	Active           RetainedStageActivation
	Peers            []RetainedStageActivation
}

// CompilePFContinuation verifies the proposed projection, a confirmed PF
// predecessor, and the exact active peer scopes.
func CompilePFContinuation(public []byte, proposed PFContinuationProjection, next domain.RouteStageAssignment,
	evidence PFContinuationEvidence, now time.Time,
) ([]byte, error) {
	if next.PFContinuation == (domain.PFRouteContinuation{}) || !next.Valid() {
		return nil, domain.ErrRouteStagePermit
	}
	active, activeProjection := evidence.Active, evidence.ActiveProjection
	if err := domain.CheckPFContinuationCapability(evidence.Capability, active.Signer,
		next.AuthorityID, next.Epoch, next.AuthorityGeneration, now); err != nil {
		return nil, err
	}
	if err := next.VerifyPredecessor(active.Receipt, active.Signer); err != nil ||
		!active.matches(active.Receipt.Receipt.Permit.Target, now) ||
		policyDigest(activeProjection) != active.Receipt.Receipt.Permit.Assignment.ProjectedArtifactDigest {
		return nil, domain.ErrPFContinuationInactive
	}
	release, err := verifyPFContinuationPublicRelease(public, next)
	if err != nil {
		return nil, err
	}
	previous := active.Receipt.Receipt.Permit
	observed, _ := time.Parse(time.RFC3339Nano, active.Receipt.Receipt.ObservedAt)
	scope := RouteScope{NodeID: next.Scope.NodeID, NamespaceID: next.Scope.NamespaceID}
	stagedScope := StagedRouteScope{RouteScope: scope, Platform: RoutePlatformOPNsense}
	var installed *domain.OPNsensePolicyPreparation
	var installedLocal *domain.OPNsensePolicyProgram
	if previous.Assignment.PFContinuation == (domain.PFRouteContinuation{}) {
		projection, err := ProjectStagedRouteNodeArtifact(public, next.Scope.TenantID, stagedScope, next.Release.PlanHash)
		if err != nil || !slices.Equal(activeProjection, projection) {
			return nil, domain.ErrPFContinuationInactive
		}
		original, _, err := VerifyStagedRoutePermit(projection, previous, observed)
		if err != nil || original.OPNsense == nil {
			return nil, domain.ErrPFContinuationInactive
		}
		installed = original.OPNsense.Native.Policy
		if installed != nil && installed.MeshLocal != nil {
			installedLocal = &installed.MeshLocal.Program
		}
	} else {
		prior, _, err := VerifyPFContinuationStage(activeProjection, previous, observed)
		if err != nil || verifyPFContinuationProjection(release, prior, previous.Assignment, activeProjection) != nil {
			return nil, domain.ErrPFContinuationInactive
		}
		installed = prior.Plan.Native.Policy
		installedLocal = prior.LocalProgram
	}

	raw, err := json.Marshal(proposed)
	if err != nil || len(raw) > maxPlanIRBytes {
		return nil, domain.ErrPFRetainedMeshChanged
	}
	if err := verifyPFContinuationProjection(release, proposed, next, raw); err != nil {
		return nil, err
	}
	p := proposed.Plan.Native.Policy
	if installed == nil || !reflect.DeepEqual(p.ContinuationProtection.PreviousLocal, installedLocal) ||
		p.GroupBeforeDigest != installed.CandidateGroupDigest ||
		p.DNS != nil && (installed.DNS == nil || !reflect.DeepEqual(p.DNS.Previous, installed.Program.DNS) ||
			p.DNS.Native.CurrentIncludeSHA256 != installed.DNS.Native.CandidateIncludeSHA256) {
		return nil, domain.ErrPFContinuationInactive
	}
	if err := VerifyPFContinuationRetainedPeers(public, next, evidence.Peers, now); err != nil {
		return nil, err
	}
	return raw, nil
}

func verifyPFContinuationPublicRelease(public []byte, assignment domain.RouteStageAssignment) (mixedRouteCompilationV2, error) {
	if policyDigest(public) != assignment.Release.ArtifactDigest {
		return mixedRouteCompilationV2{}, domain.ErrPFRetainedMeshChanged
	}
	release, err := verifyMixedRouteArtifactV2(public, assignment.Scope.TenantID, assignment.Release.PlanHash)
	if err != nil || release.SchemaVersion != MixedRoutePlanSchemaV3 || release.IR.MeshRetirement != 0 || len(release.IR.Mesh) == 0 {
		return mixedRouteCompilationV2{}, domain.ErrPFRetainedMeshChanged
	}
	return release, nil
}

// PFContinuationDigests binds the scoped candidate and the public release
// separately. The retained digest stays stable across local policy revisions.
func PFContinuationDigests(raw []byte, release domain.RouteStageRelease, scope domain.NodeRecoveryScope) (projection, plan, retained string) {
	anchor, _ := json.Marshal(struct {
		Release domain.RouteStageRelease
		Scope   domain.NodeRecoveryScope
	}{release, scope})
	return policyDigest(raw),
		policyDigest(append([]byte("switchyard.pf-continuation-plan.v1\x00"), raw...)),
		policyDigest(append([]byte("switchyard.pf-retained-mesh.v1\x00"), anchor...))
}

func verifyPFContinuationProjection(release mixedRouteCompilationV2, candidate PFContinuationProjection,
	assignment domain.RouteStageAssignment, raw []byte,
) error {
	projection, plan, retained := PFContinuationDigests(raw, assignment.Release, assignment.Scope)
	if candidate.SchemaVersion != PFContinuationProjectionVersion || assignment.ProjectedArtifactDigest != projection ||
		assignment.PFContinuation.PlanHash != plan || assignment.PFContinuation.RetainedMeshDigest != retained ||
		!reflect.DeepEqual(candidate.Paths, release.IR.Mesh) || !reflect.DeepEqual(candidate.PublicSteps, release.Steps) {
		return domain.ErrPFRetainedMeshChanged
	}
	scope := RouteScope{NodeID: assignment.Scope.NodeID, NamespaceID: assignment.Scope.NamespaceID}
	i := slices.IndexFunc(release.OPNsense, func(plan OPNsenseStagedPlan) bool { return plan.Native.scope() == scope })
	if i < 0 || !sameRetainedPFMesh(release.OPNsense[i], candidate.Plan, candidate.LocalProgram) {
		return domain.ErrPFRetainedMeshChanged
	}
	return nil
}

func sameRetainedPFMesh(original, candidate OPNsenseStagedPlan, local *domain.OPNsensePolicyProgram) bool {
	p, next := original.Native.Policy, candidate.Native.Policy
	if p == nil || next == nil || !ValidOPNsensePolicyPreparation(*next) || next.MeshLocal != nil ||
		next.Removal != nil || next.WithdrawFrom != nil ||
		next.ExternalModelDigest != p.ExternalModelDigest || next.NativeUnmanagedDigest != p.NativeUnmanagedDigest ||
		(next.DNS == nil) != (p.DNS == nil) || next.DNS != nil &&
		(next.DNS.Native.ExternalSHA256 != p.DNS.Native.ExternalSHA256 ||
			next.DNS.Native.CandidateIncludeSHA256 != p.DNS.Native.CandidateIncludeSHA256) {
		return false
	}
	origPaths, nextPaths := original.PreparedPaths, candidate.PreparedPaths
	if len(origPaths) == 0 || len(origPaths) != len(nextPaths) {
		return false
	}
	oldDigest, newDigest := p.Digest(), next.Digest()
	for i, oldPath := range origPaths {
		newPath := nextPaths[i]
		if !newPath.Valid() || newPath.PreparationDigest != newDigest || oldPath.PreparationDigest != oldDigest {
			return false
		}
		newPath.PreparationDigest = oldDigest
		if newPath != oldPath {
			return false
		}
	}
	original.Native.Policy, candidate.Native.Policy = nil, nil
	original.PreparedPaths, candidate.PreparedPaths = nil, nil
	if !reflect.DeepEqual(original, candidate) {
		return false
	}
	baseMesh := p.Program
	if p.MeshLocal != nil {
		baseMesh = pfProgramWithoutLocal(baseMesh, p.MeshLocal.Program)
	}
	protection := next.ContinuationProtection
	return protection != nil && reflect.DeepEqual(protection.Mesh, baseMesh) && reflect.DeepEqual(protection.NextLocal, local)
}

// pfProgramWithoutLocal selects mesh rules from a verified legacy
// preparation. Filter egresses by the exact mesh rules that reference them.
func pfProgramWithoutLocal(program, local domain.OPNsensePolicyProgram) domain.OPNsensePolicyProgram {
	program.Model.Sources = slices.DeleteFunc(slices.Clone(program.Model.Sources), func(source domain.OPNsensePolicySource) bool {
		return slices.Contains(local.Model.Sources, source)
	})
	program.Rules = slices.DeleteFunc(slices.Clone(program.Rules), func(rule domain.OPNsensePolicyRule) bool {
		return isOPNsenseLocalRule(local, rule)
	})
	program.Model.Egresses = slices.DeleteFunc(slices.Clone(program.Model.Egresses), func(egress domain.OPNsensePolicyEgress) bool {
		return !slices.ContainsFunc(program.Rules, func(rule domain.OPNsensePolicyRule) bool {
			return rule.EgressID == egress.ID && rule.Gateway != nil && *rule.Gateway == egress.Gateway
		})
	})
	return program
}

// ComposePFLocalProgram attaches one local policy to the existing PF group.
// The mesh rules retain their exact order, leases, gateways, and resolver.
func ComposePFLocalProgram(mesh domain.OPNsensePolicyProgram, local *domain.OPNsensePolicyProgram) (domain.OPNsensePolicyProgram, error) {
	if len(RenderOPNsensePolicy(mesh)) == 0 || mesh.Model.RemovalOf != "" {
		return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
	}
	if local == nil {
		return mesh, nil
	}
	m, l := mesh.Model, local.Model
	if m.TenantID != l.TenantID || m.NodeID != l.NodeID || m.NamespaceID != l.NamespaceID || m.SystemVersion != l.SystemVersion ||
		m.Lease != l.Lease || !reflect.DeepEqual(m.Scope, l.Scope) || !compatibleOPNsenseLocalResolver(l, m.DNSResolver) ||
		local.SchemaVersion != domain.OPNsensePolicyVersion || local.DNS != nil || l.RemovalOf != "" ||
		len(l.Sources) == 0 || len(mesh.Rules)+len(local.Rules) > MaxOPNsensePolicyRules || len(RenderOPNsensePolicy(*local)) == 0 {
		return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
	}
	if slices.ContainsFunc(local.Rules, func(rule domain.OPNsensePolicyRule) bool {
		return !isOPNsenseLocalRule(*local, rule)
	}) {
		return domain.OPNsensePolicyProgram{}, domain.ErrPFRetainedMeshChanged
	}
	for _, source := range l.Sources {
		for _, shared := range m.Sources {
			if OPNsensePolicySourcesOverlap(source, shared) {
				return domain.OPNsensePolicyProgram{}, domain.ErrPFRetainedMeshChanged
			}
		}
	}
	mesh.Model.Sources = append(slices.Clone(m.Sources), l.Sources...)
	mesh.Model.Egresses = slices.Clone(m.Egresses)
	for _, localExit := range l.Egresses {
		index := slices.IndexFunc(mesh.Model.Egresses, func(exit domain.OPNsensePolicyEgress) bool {
			return exit.ID == localExit.ID && exit.Gateway.NextHop.BitLen() == localExit.Gateway.NextHop.BitLen()
		})
		if index < 0 {
			mesh.Model.Egresses = append(mesh.Model.Egresses, localExit)
		} else if mesh.Model.Egresses[index] != localExit {
			return domain.OPNsensePolicyProgram{}, domain.ErrPFRetainedMeshChanged
		}
	}
	mesh.Rules = append(slices.Clone(mesh.Rules), local.Rules...)
	if len(RenderOPNsensePolicy(mesh)) == 0 {
		return domain.OPNsensePolicyProgram{}, ErrInvalidPlan
	}
	return mesh, nil
}

// PFContinuationOperation derives the existing four native stages for one
// PF scope. The immutable public graph is retained as proof; it supplies no
// executable steps to the local continuation.
func PFContinuationOperation(projection PFContinuationProjection, stage domain.NativeStage) (StagedRouteOperation, error) {
	native := projection.Plan.Native
	scope := StagedRouteScope{RouteScope: native.scope(), Platform: RoutePlatformOPNsense}
	if projection.SchemaVersion != PFContinuationProjectionVersion || native.Policy == nil ||
		scope.NamespaceID != "root" || !stage.IsRouteStage() || native.Policy.ContinuationProtection == nil ||
		!ValidOPNsensePolicyPreparation(*native.Policy) {
		return StagedRouteOperation{}, domain.ErrRouteStagePermit
	}
	steps, err := (mixedStageGraph{}).steps(mixedRouteCompilationV2{OPNsense: []OPNsenseStagedPlan{projection.Plan}})
	if err != nil {
		return StagedRouteOperation{}, err
	}
	var result StagedRouteOperation
	for _, step := range steps {
		target := StagedRouteStep{Scope: scope, Step: step}
		if step.Stage == stage {
			result.Local = target
		} else if stage == domain.ActivateIngress {
			result.Prerequisites = append(result.Prerequisites, target)
		}
	}
	slices.SortFunc(result.Prerequisites, func(a, b StagedRouteStep) int { return strings.Compare(a.Step.ID, b.Step.ID) })
	return result, nil
}

// VerifyPFContinuationStage is the node-side artifact check for a scoped
// permit. The controller separately rechecks capability and live mesh proof.
func VerifyPFContinuationStage(raw []byte, permit domain.RouteStagePermit, now time.Time) (PFContinuationProjection, StagedRouteOperation, error) {
	var empty PFContinuationProjection
	var missing StagedRouteOperation
	if !permit.ValidAt(now) {
		return empty, missing, domain.ErrRouteStagePermit
	}
	assignment := permit.Assignment
	candidate, err := verifyScopedPFStageProjection(raw, assignment)
	if err != nil {
		return empty, missing, err
	}
	operation, err := PFContinuationOperation(candidate, permit.Target.Stage)
	if err != nil || operation.Local.Identity(assignment.Scope.TenantID) != permit.Target ||
		len(operation.Prerequisites) != len(permit.Prerequisites) {
		return empty, missing, domain.ErrRouteStagePermit
	}
	for i, step := range operation.Prerequisites {
		if step.Identity(assignment.Scope.TenantID) != permit.Prerequisites[i].Identity {
			return empty, missing, domain.ErrRouteStagePermit
		}
	}
	return candidate, operation, nil
}

func verifyScopedPFStageProjection(raw []byte, assignment domain.RouteStageAssignment) (PFContinuationProjection, error) {
	var candidate, empty PFContinuationProjection
	c := assignment.PFContinuation
	if len(raw) == 0 || len(raw) > maxPlanIRBytes || c == (domain.PFRouteContinuation{}) || !assignment.Valid() ||
		!decodeCanonicalArtifact(raw, &candidate) {
		return empty, domain.ErrRouteStagePermit
	}
	projection, plan, retained := PFContinuationDigests(raw, assignment.Release, assignment.Scope)
	p := candidate.Plan.Native.Policy
	if projection != assignment.ProjectedArtifactDigest || plan != c.PlanHash || retained != c.RetainedMeshDigest ||
		p == nil || p.Program.Model.TenantID != assignment.Scope.TenantID ||
		candidate.Plan.Native.scope() != (RouteScope{NodeID: assignment.Scope.NodeID, NamespaceID: assignment.Scope.NamespaceID}) {
		return empty, domain.ErrRouteStagePermit
	}
	if _, _, err := PFContinuationProtectionPrograms(*p); err != nil {
		return empty, err
	}
	if !reflect.DeepEqual(p.ContinuationProtection.NextLocal, candidate.LocalProgram) {
		return empty, domain.ErrPFRetainedMeshChanged
	}
	return candidate, nil
}

func (a RetainedStageActivation) matches(expected domain.RouteStageIdentity, now time.Time) bool {
	p := a.Receipt.Receipt.Permit
	digest, err := a.Receipt.Digest()
	if err != nil || p.Target != expected || p.Target.Stage != domain.ActivateIngress ||
		a.Ready.Identity != expected || a.Ready.AssignmentFence != p.Assignment.Fence ||
		a.Ready.AttemptFence != p.AttemptFence || a.Ready.ReceiptDigest != digest || a.Ready.ReadyRevision <= 0 ||
		a.Receipt.Verify(p, a.Signer) != nil {
		return false
	}
	stamp := a.Receipt.Receipt.ObservedAt
	if a.Observation != nil {
		if a.Observation.Verify(a.Signer) != nil || !a.Observation.Observation.Matches(a.Receipt) {
			return false
		}
		stamp = a.Observation.Observation.ObservedAt
	}
	at, err := time.Parse(time.RFC3339Nano, stamp)
	return err == nil && !at.After(now.Add(2*time.Second)) && now.Before(at.Add(domain.RouteStageReadinessLifetime))
}

func VerifyPFContinuationRetainedPeers(public []byte, next domain.RouteStageAssignment, peers []RetainedStageActivation, now time.Time) error {
	steps, err := StagedRouteReleaseActivations(public, next.Scope.TenantID, next.Release.PlanHash)
	if err != nil || len(steps) < 2 || len(peers) != len(steps)-1 {
		return domain.ErrPFRetainedPeerNotReady
	}
	for _, step := range steps {
		id := step.Identity(next.Scope.TenantID)
		if id.Scope == next.Scope {
			continue
		}
		i := slices.IndexFunc(peers, func(ready RetainedStageActivation) bool { return ready.Ready.Identity == id })
		if i < 0 {
			return domain.ErrPFRetainedPeerNotReady
		}
		peer := peers[i]
		permit := peer.Receipt.Receipt.Permit
		a := permit.Assignment
		if a.Release != next.Release || a.AuthorityID != next.AuthorityID || a.Epoch != next.Epoch ||
			a.AuthorityGeneration != next.AuthorityGeneration || a.PFContinuation != (domain.PFRouteContinuation{}) ||
			!peer.matches(id, now) {
			return domain.ErrPFRetainedPeerNotReady
		}
		projection, err := ProjectStagedRouteNodeArtifact(public, next.Scope.TenantID, step.Scope, next.Release.PlanHash)
		if err != nil {
			return domain.ErrPFRetainedPeerNotReady
		}
		observed, _ := time.Parse(time.RFC3339Nano, peer.Receipt.Receipt.ObservedAt)
		if _, _, err := VerifyStagedRoutePermit(projection, permit, observed); err != nil {
			return domain.ErrPFRetainedPeerNotReady
		}
	}
	return nil
}
