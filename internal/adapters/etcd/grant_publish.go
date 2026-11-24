package etcd

import (
	"context"
	"encoding/json"
	"errors"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/authorizer"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var _ grantadmin.Authority = (*Store)(nil)

func (s *Store) SetInitialGrantFence(ctx context.Context, plan grantadmin.Plan) error {
	if s == nil || s.writer == nil || ctx == nil || plan.Validate() != nil || plan.Epoch != s.writer.head.Epoch ||
		plan.BaseGeneration != 0 || plan.Before.PGRevision != 0 {
		return grantadmin.ErrUnknown
	}
	initial := domain.AuthFence{TenantID: plan.TenantID, AuthorityEpoch: plan.Epoch, Generation: 1, Phase: domain.AuthFenceActive, Snapshot: plan.After}
	tenant := s.root + "/tenants/" + component(plan.TenantID) + "/"
	ops, err := grantPublishOps(tenant, initial, plan)
	if err != nil {
		return err
	}
	ops = append(ops, clientv3.OpPut(tenant+"auth/epoch", plan.Epoch))
	result, err := s.txn(ctx).If(clientv3.Compare(clientv3.Version(tenant), "=", 0).WithPrefix()).Then(ops...).Commit()
	if err != nil {
		return grantadmin.ErrUnknown
	}
	if result.Succeeded {
		return nil
	}
	// A lost response may have left the exact first snapshot committed.
	fence, epoch, err := s.ReadFence(ctx, plan.TenantID)
	if err != nil || fence.Fence != initial {
		return grantadmin.ErrConflict
	}
	preconditions, err := controller.CheckActiveAuthFence(fence, epoch)
	if err != nil {
		return grantadmin.ErrUnknown
	}
	commit, read, err := s.ReadSnapshot(ctx, preconditions)
	if err != nil {
		return grantadmin.ErrUnknown
	}
	observed, err := authorizer.DescribeSnapshot(plan.After.PGRevision, commit, read)
	if err != nil || observed != plan.After {
		return grantadmin.ErrUnknown
	}
	return nil
}

func (s *Store) SetGrantFence(ctx context.Context, proposal domain.AuthFenceProposal, plan grantadmin.Plan) error {
	if s == nil || s.writer == nil || ctx == nil || proposal.Next == nil || plan.Validate() != nil {
		return grantadmin.ErrUnknown
	}
	fence := *proposal.Next
	preconditions := proposal.Preconditions
	if fence.TenantID != plan.TenantID || fence.TenantID != preconditions.TenantID ||
		fence.AuthorityEpoch != plan.Epoch || fence.AuthorityEpoch != s.writer.head.Epoch || fence.AuthorityEpoch != preconditions.AuthorityEpoch ||
		fence.Generation != plan.BaseGeneration+1 || fence.Operation.ID != plan.OperationID ||
		preconditions.FenceRevision == 0 || preconditions.EpochRevision == 0 {
		return grantadmin.ErrUnknown
	}
	switch fence.Phase {
	case domain.AuthFenceTransition:
		if fence.Snapshot != plan.Before {
			return grantadmin.ErrUnknown
		}
	case domain.AuthFenceAppliedVerified, domain.AuthFenceActive:
		if fence.Snapshot != plan.After {
			return grantadmin.ErrUnknown
		}
	default:
		return grantadmin.ErrUnknown
	}
	tenant := s.root + "/tenants/" + component(plan.TenantID) + "/"
	ops, err := grantPublishOps(tenant, fence, plan)
	if err != nil {
		return err
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: plan.TenantID}, 0, "")
	result, err := s.txn(ctx).If(s.authConditions(keys, preconditions)...).Then(ops...).Commit()
	if err != nil {
		return grantadmin.ErrUnknown
	}
	if !result.Succeeded {
		return grantadmin.ErrConflict
	}
	return nil
}

func grantPublishOps(tenant string, fence domain.AuthFence, plan grantadmin.Plan) ([]clientv3.Op, error) {
	raw, err := json.Marshal(fence)
	if err != nil {
		return nil, grantadmin.ErrUnknown
	}
	ops := []clientv3.Op{clientv3.OpPut(tenant+"auth/fence", string(raw))}
	if fence.Phase != domain.AuthFenceActive {
		return ops, nil
	}
	commit, commitErr := json.Marshal(plan.Commit)
	read, readErr := json.Marshal(plan.Read)
	if errors.Join(commitErr, readErr) != nil {
		return nil, grantadmin.ErrUnknown
	}
	return append(ops, clientv3.OpPut(tenant+"auth/snapshots/commit-intent", string(commit)),
		clientv3.OpPut(tenant+"auth/snapshots/inventory-read", string(read))), nil
}
