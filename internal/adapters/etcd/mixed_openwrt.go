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

func (s *Store) StartOpenWrtMeshPreparation(ctx context.Context, policy controller.AtomicCommit, operation string, path compiler.MeshRouteInput, authorize DevicePolicyAuthorizer) (PolicyPreparationView, error) {
	var empty PolicyPreparationView
	if path.PendingOpenWrt == nil || !path.PendingOpenWrt.Valid() || path.Request.TenantID != policy.TenantID ||
		path.Request.Exit.Scope.TenantID != policy.TenantID || path.EgressID != path.PendingOpenWrt.EgressID || authorize == nil {
		return empty, controller.ErrInvalidRequest
	}
	const commit = controller.CommitIntentOperation
	const read = controller.IntentReadOperation
	scope := path.Request.Exit.Scope
	target := policy
	target.ResourceID, target.ExpectedRevision = domain.EnrolledPolicyTargetResourceID(scope), 0
	if err := useDevicePolicyGrant(ctx, authorize.AuthorizeCommit, target, target.ResourceID, commit); err != nil {
		return empty, err
	}
	if err := useDevicePolicyGrant(ctx, authorize.AuthorizeIntentRead, target, target.ResourceID, read); err != nil {
		return empty, err
	}
	keys := keysFor(s.root, policy, 0, "")
	_, guards, err := s.readCompilationScope(ctx, policy, keys, policy.ExpectedRevision)
	if err != nil {
		return empty, err
	}
	_, revision, err := s.pinPreparationHead(ctx, keys, policy, nil)
	if err != nil {
		return empty, err
	}
	guards = append(guards, revision)
	ownerPins, owned, err := s.pinDevicePolicyTargetOwner(ctx, target, scope)
	if err != nil {
		return empty, err
	}
	if !owned {
		return empty, ErrDevicePolicyTargetOccupied
	}
	guards = append(guards, ownerPins...)
	target.Content, err = compiler.OpenWrtMeshIntent(policy.TenantID, *path.PendingOpenWrt)
	if err != nil {
		return empty, controller.ErrInvalidRequest
	}
	return s.startPolicyPreparation(ctx, target, operation, nil, nil, nil, path.PendingOpenWrt, guards)
}

func hasOpenWrtTerminal(path compiler.MeshRouteInput) bool {
	for _, report := range path.Reports {
		if report.Signer.Scope != path.Request.Exit.Scope {
			continue
		}
		for _, view := range report.Observations {
			if view.LastObservation != nil && view.LastObservation.Observation.Source.Kind == domain.InventoryOpenWrtNetifd &&
				slices.ContainsFunc(view.LastObservation.Observation.Snapshot.Forwarding, func(sample domain.InventoryForwardingSample) bool {
					return sample.OutgoingID == path.Request.Exit.InterfaceID && sample.Source == path.Request.Class.Source.First &&
						sample.Destination == path.Request.Class.Destination.First && sample.Model == domain.InventoryForwardingOpenWrtTerminalModel
				}) {
				return true
			}
		}
	}
	return false
}

func (s *Store) loadMeshOpenWrtPreparation(ctx context.Context, req controller.AtomicCommit, scope domain.NodeRecoveryScope,
) (compiler.OpenWrtPolicyCapabilities, []clientv3.Cmp, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	capabilities, pins, err := s.loadMeshNativePreparation(ctx, req, scope, domain.NodeEnrollmentOpenWrt)
	if err != nil {
		return empty, nil, err
	}
	var policy compiler.OpenWrtPolicyCapabilities
	if json.Unmarshal(capabilities, &policy) != nil || !policy.EnrolledExecutionVerified ||
		policy.Model.NodeID != scope.NodeID || policy.Model.NamespaceID != scope.NamespaceID || policy.Model.OwnerTenant != scope.TenantID ||
		len(policy.Preparation.Candidate.Paths) != 1 || !policy.Preparation.Candidate.Paths[0].VerifyFW4Forwarding {
		return empty, nil, preparationRequired()
	}
	return policy, pins, nil
}

func (s *Store) loadMeshNativePreparation(ctx context.Context, req controller.AtomicCommit, scope domain.NodeRecoveryScope,
	platform domain.NodeEnrollmentPlatform,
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
