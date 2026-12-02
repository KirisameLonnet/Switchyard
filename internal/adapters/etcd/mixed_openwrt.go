package etcd

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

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
	resource := domain.EnrolledPolicyTargetResourceID(scope)
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource}, 0, "")
	prefix := policyPreparationPrefix(keys)
	slotKey := prefix + "current"
	head, err := s.txn(ctx).Then(clientv3.OpGet(slotKey)).Commit()
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(head.Responses, 1)
	if err != nil || !durableAuthRecord(rows[0], 64) || !validDigest(string(rows[0].Value)) {
		return empty, nil, preparationRequired()
	}
	slot := recordCondition(slotKey, rows[0])
	id := string(rows[0].Value)
	jobKey, resultKey := prefix+"jobs/"+id, prefix+"results/"+id
	loaded, err := s.txn(ctx).If(slot).Then(clientv3.OpGet(jobKey), clientv3.OpGet(resultKey)).Commit()
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if !loaded.Succeeded {
		return empty, nil, meshEvidenceChanged()
	}
	rows, err = transactionReads(loaded.Responses, 2)
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	record, err := decodePreparationJob(rows[0], scope.TenantID, resource, id)
	job := record.Job
	if err != nil || job.Scope != scope || job.ActorID != req.ActorID || record.Fence != req.AuthorizationFence ||
		job.Admission == nil || job.Admission.Platform != domain.NodeEnrollmentOpenWrt || !job.LiveAt(time.Now()) {
		return empty, nil, preparationRequired()
	}
	signer, pins, err := s.policyPreparationSigner(ctx, scope, job.Admission, "")
	if err != nil {
		return empty, nil, err
	}
	proof, err := verifyPreparationResult(job, rows[1], signer)
	var policy compiler.OpenWrtPolicyCapabilities
	if err != nil || proof.Result.FailureCode != "" || json.Unmarshal(proof.Result.Capabilities, &policy) != nil ||
		!policy.EnrolledExecutionVerified || policy.Model.NodeID != scope.NodeID || policy.Model.NamespaceID != scope.NamespaceID ||
		policy.Model.OwnerTenant != scope.TenantID {
		return empty, nil, preparationRequired()
	}
	pins = append(pins, slot, recordCondition(jobKey, rows[0]), recordCondition(resultKey, rows[1]))
	_, version, err := s.pinPreparationHead(ctx, keys, jobScope(record), pins)
	if err != nil {
		return empty, nil, err
	}
	return policy, append(pins, version), nil
}
