package etcd

import (
	"context"
	"math"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/commitpolicy"
	"switchyard/internal/auth/policy"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// ReadFence reads the fence and its epoch mirror at one linearizable revision.
// The mirror is used by the intent transaction for CAS. Recovery must
// independently establish which epoch is safe to use.
func (s *Store) ReadFence(ctx context.Context, tenantID string) (domain.ObservedAuthFence, domain.TrustedAuthEpoch, error) {
	if s == nil || s.client == nil || s.root == "" || ctx == nil {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, ErrIndependentEpochRequired
	}
	if err := ctx.Err(); err != nil {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, err
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: tenantID}, 0, "")
	response, err := s.txn(ctx).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil || response == nil {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, controller.ErrAuthorizationUnknown
	}
	records, err := transactionReads(response.Responses, 2)
	if err != nil {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, controller.ErrAuthorizationUnknown
	}
	fenceKV, epochKV := records[0], records[1]
	var fence domain.AuthFence
	if !durableAuthRecord(fenceKV, 64<<10) || decode(fenceKV.Value, &fence) != nil || fence.TenantID != tenantID ||
		!durableAuthRecord(epochKV, 256) || string(epochKV.Value) != fence.AuthorityEpoch ||
		s.writer != nil && s.writer.head.Epoch != fence.AuthorityEpoch {
		return domain.ObservedAuthFence{}, domain.TrustedAuthEpoch{}, controller.ErrAuthorizationUnknown
	}
	return domain.ObservedAuthFence{Fence: fence, Revision: uint64(fenceKV.ModRevision)},
		domain.TrustedAuthEpoch{TenantID: tenantID, Epoch: string(epochKV.Value), Revision: uint64(epochKV.ModRevision)}, nil
}

// ReadSnapshot reads both grant records in the transaction that compares the
// observed authorization fence and epoch mirror. The consumer must verify
// their digests against the observed fence.
func (s *Store) ReadSnapshot(ctx context.Context, fence domain.AuthFencePreconditions) (commitpolicy.Snapshot, policy.Snapshot, error) {
	if s == nil || s.client == nil || s.root == "" || ctx == nil || fence.TenantID == "" || fence.AuthorityEpoch == "" ||
		fence.FenceRevision == 0 || fence.FenceRevision > math.MaxInt64 || fence.EpochRevision == 0 || fence.EpochRevision > math.MaxInt64 {
		return commitpolicy.Snapshot{}, policy.Snapshot{}, controller.ErrAuthorizationUnknown
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: fence.TenantID}, 0, "")
	snapshots := s.root + "/tenants/" + component(fence.TenantID) + "/auth/snapshots/"
	response, err := s.txn(ctx).If(s.authConditions(keys, fence)...).
		Then(clientv3.OpGet(snapshots+"commit-intent"), clientv3.OpGet(snapshots+"inventory-read")).Commit()
	if err != nil || response == nil || !response.Succeeded {
		return commitpolicy.Snapshot{}, policy.Snapshot{}, controller.ErrAuthorizationUnknown
	}
	records, err := transactionReads(response.Responses, 2)
	if err != nil || !durableAuthRecord(records[0], 1<<20) || !durableAuthRecord(records[1], 1<<20) {
		return commitpolicy.Snapshot{}, policy.Snapshot{}, controller.ErrAuthorizationUnknown
	}
	var commit commitpolicy.Snapshot
	var read policy.Snapshot
	if decode(records[0].Value, &commit) != nil || decode(records[1].Value, &read) != nil {
		return commitpolicy.Snapshot{}, policy.Snapshot{}, controller.ErrAuthorizationUnknown
	}
	return commit, read, nil
}

func durableAuthRecord(record *mvccpb.KeyValue, limit int) bool {
	return record != nil && record.CreateRevision > 0 && record.ModRevision >= record.CreateRevision &&
		record.Lease == 0 && len(record.Value) > 0 && len(record.Value) <= limit
}
