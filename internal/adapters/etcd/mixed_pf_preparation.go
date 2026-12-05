package etcd

import (
	"context"
	"errors"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var ErrMeshPFPreparationRequired = errors.New("current native OPNsense mesh preparation required")

func (s *Store) StartOPNsenseMeshPreparation(ctx context.Context, policy controller.AtomicCommit, operation string, path compiler.MeshRouteInput) (PolicyPreparationView, error) {
	var empty PolicyPreparationView
	scope := path.Request.Origin.Scope
	if path.BaseRevision != policy.ExpectedRevision || !path.ProposedPFOrigin && path.PendingPF == nil ||
		scope.TenantID != policy.TenantID || path.Request.TenantID != policy.TenantID {
		return empty, controller.ErrInvalidRequest
	}
	var sources []domain.OPNsensePolicySource
	if path.PendingPF != nil {
		sources = []domain.OPNsensePolicySource{path.PendingPF.Source}
	}
	pins, err := s.pinMeshPolicyForPreparation(ctx, policy, scope, nil)
	if err != nil {
		return empty, err
	}
	if path.Rebind != nil {
		rebindPins, err := s.meshRebindGuards(ctx, policy, []compiler.MeshRouteInput{path}, false)
		if err != nil {
			return empty, err
		}
		pins = append(pins, rebindPins...)
	}
	if path.PendingPF != nil {
		probePins, err := s.pinOPNsenseMeshProbe(ctx, path)
		if err != nil {
			return empty, err
		}
		pins = append(pins, probePins...)
	}
	projected, proof, pins, err := s.pinMeshInstalledPreparation(ctx, policy, scope, compiler.RoutePlatformOPNsense, pins)
	if err != nil {
		return empty, err
	}
	initial := projected.OPNsense == nil
	if initial && (path.PendingPF == nil || len(path.WithdrawPF) != 0) {
		return empty, preparationRequired()
	}
	target := policy
	target.ResourceID, target.ExpectedRevision = domain.EnrolledPolicyTargetResourceID(scope), 0
	input := domain.OPNsenseMeshPreparation{PolicyResourceID: policy.ResourceID, PolicyRevision: policy.ExpectedRevision, Probe: path.PendingPF}
	var expectedLocal *domain.OPNsenseMeshLocalBaseline
	var stagedLocal *domain.OPNsenseStagedLocalBaseline
	if projected.OPNsense != nil && projected.OPNsense.Native.Policy != nil {
		expectedLocal = projected.OPNsense.Native.Policy.MeshLocal
		stagedLocal = compiler.OPNsenseMeshStagedLocal(*projected.OPNsense.Native.Policy, proof)
	}
	var ownerPins []clientv3.Cmp
	var local *independentPFBasis
	if stagedLocal != nil {
		ownerPins, err = s.pinMeshStagedLocal(ctx, policy, scope, stagedLocal, sources)
		target.ExpectedRevision = stagedLocal.Proof.Activation.Receipt.Permit.Assignment.PFContinuation.LocalRelease.Revision
	} else {
		ownerPins, local, err = s.pinMeshNativeTargetBasis(ctx, policy, scope, sources, expectedLocal)
	}
	if err != nil {
		return empty, err
	}
	pins = append(pins, ownerPins...)
	if local != nil {
		target.ExpectedRevision = local.receipt.Installation.Permit.TargetRevision
		if initial {
			input.InitialLocal, input.InitialTemplate, input.Prior = &local.receipt, &local.template, local.preparation
		}
	}
	if domain.IsManagedPolicyPackageID(policy.ResourceID) && len(path.WithdrawPF) == 0 {
		draft, err := s.readPolicyPackage(ctx, controller.AtomicIntentRead{
			TenantID: policy.TenantID, ResourceID: policy.ResourceID, AuthorizationFence: policy.AuthorizationFence,
		})
		if err != nil {
			return empty, err
		}
		if draft.snapshot == nil || draft.Record.Archived || draft.Record.PublishedRevision != policy.ExpectedRevision {
			return empty, controller.ErrRevisionConflict
		}
		condition, err := compiler.OPNsenseMeshDNSCondition(domain.Snapshot{Kind: domain.SnapshotIntent,
			Version: "mesh-pf-draft", Content: draft.Record.Draft, Digest: draft.Record.DraftDigest}, path)
		if err != nil {
			return empty, controller.RejectCompilation(err)
		}
		pins = append(pins, recordCondition(draft.metadataKey, draft.snapshot), recordCondition(draft.archiveKey, nil))
		if condition.RuleID != "" {
			group, pin, err := s.authorizedDNSDomainGroup(ctx, policy, condition.Groups[0])
			if err != nil {
				return empty, err
			}
			class := path.Request.Class
			input.DNS = &domain.OPNsenseMeshDNSSelection{IngressPointID: path.OriginIngressPointID, Source: class.Source.First,
				Destination: class.Destination.First, Protocol: uint8(class.Protocols[0]), Port: class.Ports.First,
				RuleID: condition.RuleID, Group: group}
			pins = append(pins, pin)
		}
	}
	if initial {
		guards := pfFirstMeshPreparationGuards(s.root, scope, &input)
		if len(guards) != 0 {
			checked, err := s.txn(ctx).If(guards...).Then(clientv3.OpGet(routeStageAssignmentKey(s.root, scope))).Commit()
			if err != nil {
				return empty, err
			}
			if !checked.Succeeded {
				return empty, preparationRequired()
			}
		}
		target.Content, err = compiler.OPNsenseMeshPreparationCandidate(scope, input)
		if err != nil {
			return empty, preparationRequired()
		}
		return s.startPolicyPreparation(ctx, target, operation, policyPreparationSpec{pf: &input, pins: pins})
	}
	if projected.OPNsense == nil || projected.OPNsense.Native.Policy == nil ||
		len(projected.OPNsense.PreparedPaths) == 0 && !compiler.OPNsensePolicyWithdrawsMesh(*projected.OPNsense.Native.Policy) {
		return empty, preparationRequired()
	}
	prior := *projected.OPNsense.Native.Policy
	probe := path.PendingPF
	if probe != nil && slices.ContainsFunc(prior.Program.Rules, probe.MatchesRule) {
		probe = nil // Recheck the existing pass even if its path observation expired.
	}
	var withdrawn []domain.OPNsensePolicySource
	for _, selected := range path.WithdrawPF {
		i := slices.IndexFunc(prior.Program.Model.Sources, func(source domain.OPNsensePolicySource) bool {
			return source.SubjectID == selected.SubjectID && source.Source.Addr() == selected.Address &&
				source.Source.Bits() == selected.Address.BitLen()
		})
		if i < 0 {
			return empty, preparationRequired()
		}
		withdrawn = append(withdrawn, prior.Program.Model.Sources[i])
	}
	input.Predecessor, input.Prior, input.Probe, input.WithdrawSources = proof, prior, probe, withdrawn
	target.Content, err = compiler.OPNsenseMeshPreparationCandidate(scope, input)
	if err != nil {
		return empty, preparationRequired()
	}
	return s.startPolicyPreparation(ctx, target, operation, policyPreparationSpec{pf: &input, pins: pins})
}

// The history guard also rejects a scope whose current assignment is absent
// but whose durable assignment history survived.
func pfFirstMeshPreparationGuards(root string, scope domain.NodeRecoveryScope, input *domain.OPNsenseMeshPreparation) []clientv3.Cmp {
	if input == nil || input.PolicyRevision == 0 || !input.IsInitial() {
		return nil
	}
	history := routeStageScopeKey(root, scope) + "/assignment-history/"
	return []clientv3.Cmp{recordCondition(routeStageAssignmentKey(root, scope), nil), pfScopeNotRetired(root, scope),
		recordCondition(routeStageConfirmedKey(root, scope), nil), clientv3.Compare(clientv3.Version(history), "=", 0).WithPrefix()}
}

func (s *Store) pinOPNsenseMeshProbe(ctx context.Context, path compiler.MeshRouteInput) ([]clientv3.Cmp, error) {
	if !path.PendingPF.Valid() || path.AuthorityID != s.IdentityAuthority().ID || len(path.Reports) < 2 || len(path.Reports) > compiler.MaxPathTraceStates {
		return nil, meshEvidenceChanged()
	}
	pins, err := s.meshRoleGuards(ctx, path)
	if err != nil {
		return nil, err
	}
	egress, err := s.meshNamedEgressGuards(ctx, path)
	if err != nil {
		return nil, err
	}
	pins = append(pins, egress...)
	streams := make(map[inventoryStreamKeys]inventoryStream)
	nodes := make([]compiler.WireGuardTopologyNode, 0, len(path.Reports))
	for _, report := range path.Reports {
		signer, signingPins, err := s.activeInventorySigner(ctx, report.Signer.Scope)
		if err != nil || signer != report.Signer {
			return nil, meshEvidenceChanged()
		}
		current, _, inventoryPins, err := s.meshObservationGuards(ctx, report, streams)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, compiler.WireGuardTopologyNode{Signer: signer, Catalog: domain.InventoryCatalogView{
			Complete: true, AuthorityEpoch: current.AuthorityEpoch, AuthorityGeneration: current.AuthorityGeneration,
			Observations: current.Observations, InterfaceIdentities: current.InterfaceIdentities,
		}})
		pins = append(pins, signingPins...)
		pins = append(pins, inventoryPins...)
	}
	role := domain.RoleBindingSubject{TenantID: path.Request.TenantID, NodeID: path.Request.Origin.Scope.NodeID,
		IngressPointID: path.OriginIngressPointID, SubjectID: path.Request.SubjectID}
	candidate, found := compiler.FindOPNsenseMeshOrigin(path.AuthorityID, time.Now().UTC(), path.Request, role, nodes)
	if !found || candidate.Probe != *path.PendingPF {
		return nil, meshEvidenceChanged()
	}
	return uniqueDevicePolicyGuards(pins), nil
}

// pinMeshInstalledPreparation supplies the previous program and signed
// activation. An as-yet unused scope can begin from its sealed native template.
func (s *Store) pinMeshInstalledPreparation(ctx context.Context, policy controller.AtomicCommit, scope domain.NodeRecoveryScope,
	platform compiler.RoutePlatform, pins []clientv3.Cmp,
) (compiler.StagedRouteNodeArtifact, domain.SignedRouteStageReceipt, []clientv3.Cmp, error) {
	var empty compiler.StagedRouteNodeArtifact
	var noReceipt domain.SignedRouteStageReceipt
	assignmentKey, activeKey := routeStageAssignmentKey(s.root, scope), routeStageConfirmedKey(s.root, scope)
	policyKey := keysFor(s.root, policy, 0, "").current
	read, err := s.txn(ctx).If(uniqueDevicePolicyGuards(pins)...).Then(
		clientv3.OpGet(assignmentKey), clientv3.OpGet(activeKey), clientv3.OpGet(policyKey)).Commit()
	if err != nil {
		return empty, noReceipt, nil, err
	}
	if !read.Succeeded {
		return empty, noReceipt, nil, controller.ErrRevisionConflict
	}
	rows, err := transactionReads(read.Responses, 3)
	if err != nil {
		return empty, noReceipt, nil, err
	}
	if rows[0] == nil && rows[1] == nil {
		return empty, noReceipt, append(pins, recordCondition(assignmentKey, nil), recordCondition(activeKey, nil)), nil
	}
	stagedScope := stageProjectionScope(scope, string(platform))
	scoped, err := s.enrolledStageSigners(ctx, policy.TenantID, []compiler.StagedRouteScope{stagedScope}, false)
	if err != nil {
		return empty, noReceipt, nil, err
	}
	if scoped != s {
		pins = append(pins, scoped.enrollment.guards...)
	}
	head, err := readCurrent(rows[2])
	record, assignmentErr := scoped.readStagedRouteAssignment(rows[0], scope)
	proof, valid := readSignedRouteStage(rows[1], scoped.writer.head)
	permit := proof.Receipt.Permit
	release := record.Assignment.Release
	if err != nil || assignmentErr != nil || !valid || permit.Target.Stage != domain.ActivateIngress ||
		record.Assignment.Platform != string(platform) ||
		release.ResourceID != policy.ResourceID || release.Revision != policy.ExpectedRevision ||
		head.Revision != release.Revision || head.WorkID != release.WorkID {
		return empty, noReceipt, nil, preparationRequired()
	}
	historyKey, receiptKey := routeStageAssignmentHistory(s.root, record.Assignment), routeStageReceiptKey(s.root, scope, permit.OperationID)
	activePins := append(pins, recordCondition(assignmentKey, rows[0]), recordCondition(activeKey, rows[1]), recordCondition(policyKey, rows[2]))
	archiveKeys := []string{historyKey, receiptKey}
	if permit.Assignment != record.Assignment {
		// A partial release can leave this node on the exact activation named
		// by its new assignment. Use that program, never the uninstalled one.
		if record.PredecessorRevision != rows[1].ModRevision || record.PredecessorOperation != permit.OperationID {
			return empty, noReceipt, nil, preparationRequired()
		}
		_, priorPins, err := scoped.pinStagePredecessorHistory(ctx, record.Assignment, permit.OperationID, nil)
		if err != nil {
			return empty, noReceipt, nil, preparationRequired()
		}
		activePins = append(activePins, priorPins...)
		archiveKeys = append(archiveKeys, routeStageAssignmentHistory(s.root, permit.Assignment))
	}
	archive, err := s.txn(ctx).If(uniqueDevicePolicyGuards(activePins)...).Then(routedDependencyReads(archiveKeys)...).Commit()
	if err != nil {
		return empty, noReceipt, nil, err
	}
	if !archive.Succeeded {
		return empty, noReceipt, nil, controller.ErrRevisionConflict
	}
	archived, err := transactionReads(archive.Responses, len(archiveKeys))
	if err != nil || !stagedAssignmentMatchesHistory(rows[0], archived[0]) ||
		!immutableKV(archived[1]) || !sameDurableAssignment(rows[1], archived[1]) {
		return empty, noReceipt, nil, preparationRequired()
	}
	if len(archived) == 3 {
		record, err = scoped.readStagedRouteAssignment(archived[2], scope)
		if err != nil || record.Assignment != permit.Assignment {
			return empty, noReceipt, nil, preparationRequired()
		}
	}
	projected, _, err := compiler.VerifyAssignedStagedRouteOperation(record.Projection, permit.Assignment, domain.ActivateIngress)
	if err != nil || projected.Inputs.CompilerVersion != compiler.MixedRouteReleaseCompilerV3 {
		return empty, noReceipt, nil, preparationRequired()
	}
	return projected, proof, append(activePins, recordCondition(historyKey, archived[0]), recordCondition(receiptKey, archived[1])), nil
}
