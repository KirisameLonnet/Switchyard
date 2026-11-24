package etcd

import (
	"context"

	"go.etcd.io/etcd/api/v3/mvccpb"

	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/domain"
)

// ReadFence reads the tenant's authorization fence and its epoch with
// linearizable single-key Get operations (clientv3 default consistency,
// served through the leader). The recovery protocol supplies the
// non-rollbackability of the returned epoch.
func (s *Store) ReadFence(ctx context.Context, tenantID string) (domain.ObservedAuthFence, domain.TrustedAuthEpoch, error) {
	if s == nil || s.client == nil || s.root == "" || ctx == nil {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, ErrIndependentEpochRequired
	}
	if err := ctx.Err(); err != nil {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, err
	}
	tenant := s.root + "/tenants/" + component(tenantID)
	fenceKV, err := s.get(ctx, tenant+"/auth/fence")
	if err != nil {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, err
	}
	epochKV, err := s.get(ctx, tenant+"/auth/epoch")
	if err != nil {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, err
	}
	var fence domain.AuthFence
	if !immutableKV(fenceKV) || decode(fenceKV.Value, &fence) != nil || fence.TenantID != tenantID {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, ErrIndependentEpochRequired
	}
	// The epoch key is immutable at its current revision once written; any
	// other state is not a trusted epoch.
	if !immutableKV(epochKV) || string(epochKV.Value) == "" {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, ErrIndependentEpochRequired
	}
	return domain.ObservedAuthFence{Fence: fence, Revision: uint64(fenceKV.ModRevision)},
		domain.TrustedAuthEpoch{TenantID: tenantID, Epoch: string(epochKV.Value), Revision: uint64(epochKV.ModRevision)}, nil
}

// ReadSnapshot decodes the fenced tenant's commit-intent and read grant
// snapshots from their authority keys. Completeness and provenance remain
// the caller's responsibility.
func (s *Store) ReadSnapshot(ctx context.Context, tenantID string) (commitpolicy.Snapshot, policy.Snapshot, error) {
	commitKV, err := s.get(ctx, s.root+"/tenants/"+component(tenantID)+"/auth/snapshots/commit-intent")
	if err != nil {
		return commitpolicy.Snapshot{}, policy.Snapshot{}, err
	}
	readKV, err := s.get(ctx, s.root+"/tenants/"+component(tenantID)+"/auth/snapshots/inventory-read")
	if err != nil {
		return commitpolicy.Snapshot{}, policy.Snapshot{}, err
	}
	var commit commitpolicy.Snapshot
	if decode(commitKV.Value, &commit) != nil {
		return commitpolicy.Snapshot{}, policy.Snapshot{}, err
	}
	var read policy.Snapshot
	if decode(readKV.Value, &read) != nil {
		return commitpolicy.Snapshot{}, policy.Snapshot{}, err
	}
	return commit, read, nil
}

func (s *Store) get(ctx context.Context, key string) (*mvccpb.KeyValue, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resp, err := s.client.Get(ctx, key)
	if err != nil || resp == nil || resp.Header == nil || resp.Header.Revision <= 0 || len(resp.Kvs) != 1 {
		return nil, ErrIndependentEpochRequired
	}
	kv := *resp.Kvs[0]
	return &kv, nil
}
