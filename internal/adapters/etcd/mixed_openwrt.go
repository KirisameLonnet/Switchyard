package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var ErrMeshOpenWrtPreparationRequired = errors.New("current native OpenWrt mesh preparation required")

func (s *Store) StartOpenWrtMeshPreparation(ctx context.Context, policy controller.AtomicCommit, operation string, path compiler.MeshRouteInput) (PolicyPreparationView, error) {
	var empty PolicyPreparationView
	if path.PendingOpenWrt == nil || !path.PendingOpenWrt.Valid() || path.Request.TenantID != policy.TenantID ||
		path.Request.Exit.Scope.TenantID != policy.TenantID || path.EgressID != path.PendingOpenWrt.EgressID ||
		path.BaseRevision != policy.ExpectedRevision {
		return empty, controller.ErrInvalidRequest
	}
	scope := path.Request.Exit.Scope
	target := policy
	target.ResourceID, target.ExpectedRevision = domain.EnrolledPolicyTargetResourceID(scope), 0
	guards, err := s.meshPreparationGuards(ctx, policy, scope)
	if err != nil {
		return empty, err
	}
	terminal := *path.PendingOpenWrt
	terminal.PolicyResourceID, terminal.PolicyRevision = policy.ResourceID, policy.ExpectedRevision
	terminal.WithdrawSources = path.WithdrawOpenWrt
	if policy.ExpectedRevision != 0 {
		projected, proof, pins, err := s.pinMeshInstalledPreparation(ctx, policy, scope, compiler.RoutePlatformOpenWrt, guards)
		if err != nil {
			return empty, err
		}
		guards = pins
		if projected.OpenWrt != nil {
			terminal.Predecessor, terminal.Prior = &proof, &projected.OpenWrt.Preparation
			terminal.PreservePriorRoutes = true
		}
	}
	target.Content, err = compiler.OpenWrtMeshIntent(policy.TenantID, terminal)
	if err != nil {
		return empty, controller.ErrInvalidRequest
	}
	return s.startPolicyPreparation(ctx, target, operation, policyPreparationSpec{openWrt: &terminal, pins: guards})
}

func (s *Store) meshPreparationGuards(ctx context.Context, policy controller.AtomicCommit, scope domain.NodeRecoveryScope) ([]clientv3.Cmp, error) {
	ownerPins, err := s.pinMeshNativeTarget(ctx, policy, scope)
	if err != nil {
		return nil, err
	}
	ownerKey := meshRoutingOwnerKey(s.root, scope.NodeID, scope.NamespaceID)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(ownerKey)).Commit()
	if err != nil {
		return nil, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return nil, err
	}
	if !matchesMeshRoutingOwner(rows[0], policy) {
		return nil, ErrDevicePolicyTargetOccupied
	}
	keys := keysFor(s.root, policy, 0, "")
	_, guards, err := s.readCompilationScope(ctx, policy, keys, policy.ExpectedRevision)
	if err != nil {
		return nil, err
	}
	_, revision, err := s.pinPreparationHead(ctx, keys, policy, nil)
	if err != nil {
		return nil, err
	}
	guards = append(guards, revision, recordCondition(ownerKey, rows[0]))
	return append(guards, ownerPins...), nil
}

func hasOpenWrtTerminal(path compiler.MeshRouteInput) bool {
	return observedOpenWrtTerminalDigest(path, "")
}

func observedOpenWrtTerminalDigest(path compiler.MeshRouteInput, digest string) bool {
	for _, report := range path.Reports {
		if report.Signer.Scope != path.Request.Exit.Scope {
			continue
		}
		for _, view := range report.Observations {
			if view.LastObservation != nil && view.LastObservation.Observation.Source.Kind == domain.InventoryOpenWrtNetifd &&
				slices.ContainsFunc(view.LastObservation.Observation.Snapshot.Forwarding, func(sample domain.InventoryForwardingSample) bool {
					return sample.OutgoingID == path.Request.Exit.InterfaceID && sample.Source == path.Request.Class.Source.First &&
						sample.Destination == path.Request.Class.Destination.First && sample.Model == domain.InventoryForwardingOpenWrtTerminalModel &&
						(digest == "" || sample.NativeSHA256 == digest)
				}) {
				return true
			}
		}
	}
	return false
}

func (s *Store) loadMeshOpenWrtPreparation(ctx context.Context, req controller.AtomicCommit, scope domain.NodeRecoveryScope, withdrawn []domain.MeshDeviceSource,
) (compiler.OpenWrtPolicyCapabilities, []clientv3.Cmp, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	capabilities, pins, err := s.loadMeshNativePreparation(ctx, req, scope, domain.NodeEnrollmentOpenWrt, withdrawn)
	if err != nil {
		return empty, nil, err
	}
	var policy compiler.OpenWrtPolicyCapabilities
	if json.Unmarshal(capabilities, &policy) != nil || !policy.EnrolledExecutionVerified ||
		policy.Model.NodeID != scope.NodeID || policy.Model.NamespaceID != scope.NamespaceID || policy.Model.OwnerTenant != scope.TenantID ||
		len(policy.Preparation.Candidate.Paths) == 0 || slices.ContainsFunc(policy.Preparation.Candidate.Paths, func(path domain.OpenWrtPolicyRouteLease) bool {
		return !path.VerifyFW4Forwarding
	}) {
		return empty, nil, preparationRequired()
	}
	return policy, pins, nil
}

func (s *Store) loadMeshNativePreparation(ctx context.Context, req controller.AtomicCommit, scope domain.NodeRecoveryScope,
	platform domain.NodeEnrollmentPlatform, withdrawn []domain.MeshDeviceSource,
) ([]byte, []clientv3.Cmp, error) {
	resource := domain.EnrolledPolicyTargetResourceID(scope)
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource}, 0, "")
	prefix := policyPreparationPrefix(keys)
	slotKey := prefix + "current"
	head, err := s.txn(ctx).Then(clientv3.OpGet(slotKey)).Commit()
	if err != nil {
		return nil, nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(head.Responses, 1)
	if err != nil || !durableAuthRecord(rows[0], 64) || !validDigest(string(rows[0].Value)) {
		return nil, nil, preparationRequired()
	}
	slot := recordCondition(slotKey, rows[0])
	id := string(rows[0].Value)
	jobKey, resultKey := prefix+"jobs/"+id, prefix+"results/"+id
	loaded, err := s.txn(ctx).If(slot).Then(clientv3.OpGet(jobKey), clientv3.OpGet(resultKey)).Commit()
	if err != nil {
		return nil, nil, controller.ErrOutcomeUnknown
	}
	if !loaded.Succeeded {
		return nil, nil, meshEvidenceChanged()
	}
	rows, err = transactionReads(loaded.Responses, 2)
	if err != nil {
		return nil, nil, controller.ErrOutcomeUnknown
	}
	record, err := decodePreparationJob(rows[0], scope.TenantID, resource, id)
	job := record.Job
	if err != nil || job.Scope != scope || job.ActorID != req.ActorID || record.Fence != req.AuthorizationFence ||
		job.Admission == nil || job.Admission.Platform != platform || !job.LiveAt(time.Now()) {
		return nil, nil, preparationRequired()
	}
	if platform == domain.NodeEnrollmentOpenWrt && (job.OpenWrtMesh == nil || job.OpenWrtMesh.PolicyResourceID != req.ResourceID ||
		job.OpenWrtMesh.PolicyRevision != req.ExpectedRevision || !slices.Equal(job.OpenWrtMesh.WithdrawSources, withdrawn)) {
		return nil, nil, preparationRequired()
	}
	if platform == domain.NodeEnrollmentOPNsense && (req.ExpectedRevision != 0 || job.OPNsenseMesh != nil) && (job.OPNsenseMesh == nil ||
		job.OPNsenseMesh.PolicyResourceID != req.ResourceID || job.OPNsenseMesh.PolicyRevision != req.ExpectedRevision ||
		!slices.EqualFunc(job.OPNsenseMesh.WithdrawSources, withdrawn, func(native domain.OPNsensePolicySource, selected domain.MeshDeviceSource) bool {
			return native.SubjectID == selected.SubjectID && native.Source.Addr() == selected.Address && native.Source.Bits() == selected.Address.BitLen()
		})) {
		return nil, nil, preparationRequired()
	}
	signer, pins, err := s.policyPreparationSigner(ctx, scope, job.Admission, "")
	if err != nil {
		return nil, nil, err
	}
	proof, err := verifyPreparationResult(job, rows[1], signer)
	if err != nil || proof.Result.FailureCode != "" {
		return nil, nil, preparationRequired()
	}
	pins = append(pins, slot, recordCondition(jobKey, rows[0]), recordCondition(resultKey, rows[1]))
	_, version, err := s.pinPreparationHead(ctx, keys, jobScope(record), pins)
	if err != nil {
		return nil, nil, err
	}
	return proof.Result.Capabilities, append(pins, version), nil
}
