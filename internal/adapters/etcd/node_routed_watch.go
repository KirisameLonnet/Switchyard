package etcd

import (
	"context"
	"errors"
	"math"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

// RoutedNodeFeed reads and watches one assignment under the node's read-only
// authority credentials. A watch event is only a reason for another read.
type RoutedNodeFeed struct {
	store   *Store
	scope   domain.NodeRecoveryScope
	allowed domain.RoutedPlanLeases
	key     string
}

func NewRoutedNodeFeed(authority *NodeBlockAuthority, reader *clientv3.Client, root string,
	scope domain.NodeRecoveryScope, allowed domain.RoutedPlanLeases,
) (*RoutedNodeFeed, error) {
	if authority == nil || authority.fence == nil || reader == nil || root == "" ||
		!sandboxNodeID(scope.TenantID) || !sandboxNodeID(scope.NodeID) || !sandboxNodeID(scope.NamespaceID) || !validRoutedLeaseIDs(allowed) {
		return nil, ErrRoutedPermit
	}
	key, _ := routedKeys(root, scope.TenantID, scope.NodeID, scope.NamespaceID, "")
	allowed.Egresses = slices.Clone(allowed.Egresses)
	return &RoutedNodeFeed{store: &Store{client: reader, root: root, writer: authority.fence}, scope: scope, allowed: allowed, key: key}, nil
}

type RoutedNodeCursor struct {
	Revision int64
	Pending  *RoutedPlanRequest
}

// Read obtains a linearizable snapshot revision even when no assignment is
// present. The returned request is a candidate, not a native write permit.
func (f *RoutedNodeFeed) Read(ctx context.Context) (RoutedNodeCursor, error) {
	var empty RoutedNodeCursor
	if ctx == nil {
		return empty, ErrRoutedPermit
	}
	response, err := f.store.txn(ctx).Then(clientv3.OpGet(f.key)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(response.Responses, 1)
	if err != nil || response.Header.Revision <= 0 || response.Header.Revision == math.MaxInt64 {
		return empty, ErrRoutedPermit
	}
	cursor := RoutedNodeCursor{Revision: response.Header.Revision}
	if rows[0] == nil {
		return cursor, nil
	}
	s := f.scope
	row, valid := decodeRoutedRecord(rows[0], s.TenantID, s.NodeID, s.NamespaceID)
	p := row.Permit
	if !valid || p.Leases.Prerouting != f.allowed.Prerouting || p.Leases.Forwarding != f.allowed.Forwarding {
		return empty, ErrRoutedPermit
	}
	for _, lease := range p.Leases.Egresses {
		if !slices.Contains(f.allowed.Egresses, lease) {
			return empty, ErrRoutedPermit
		}
	}
	cursor.Pending = &RoutedPlanRequest{TenantID: s.TenantID, NodeID: s.NodeID, NamespaceID: s.NamespaceID,
		OperationID: p.OperationID, ScopedOperation: p.ScopedOperation, NodeFence: p.NodeFence,
		ExpectedCurrentRevision: p.ExpectedCurrentRevision, Leases: p.Leases}
	return cursor, nil
}

var ErrRoutedWatchClosed = errors.New("node routed watch closed before a change")

func (f *RoutedNodeFeed) Wait(ctx context.Context, after int64) error {
	return waitExactRoutedKey(ctx, f.store.client, f.key, after)
}

func waitExactRoutedKey(ctx context.Context, client *clientv3.Client, key string, after int64) error {
	if ctx == nil || after <= 0 || after == math.MaxInt64 {
		return ErrRoutedPermit
	}
	ctx, cancel := context.WithCancel(clientv3.WithRequireLeader(ctx))
	defer cancel()
	for response := range client.Watch(ctx, key, clientv3.WithRev(after+1)) {
		if response.Canceled || response.Err() != nil {
			return errors.Join(ErrRoutedWatchClosed, response.Err())
		}
		if len(response.Events) != 0 {
			return nil
		}
	}
	return errors.Join(ErrRoutedWatchClosed, ctx.Err())
}
