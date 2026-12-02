package etcd

import (
	"context"
	"math"
	"reflect"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

type OPNsenseNodeFeed struct {
	store     *Store
	scope     domain.NodeRecoveryScope
	leases    []domain.OPNsenseRuleLease
	current   string
	watermark string
}

type OPNsenseNodeCursor struct {
	Revision  int64
	Request   *OPNsensePlanRequest
	Confirmed bool
}

func NewOPNsenseNodeFeed(authority *NodeBlockAuthority, intent *clientv3.Client, root string, scope domain.NodeRecoveryScope,
	leases []domain.OPNsenseRuleLease,
) (*OPNsenseNodeFeed, error) {
	req := OPNsensePlanRequest{NodeRecoveryScope: scope, OperationID: "feed", NodeFence: 1, Leases: leases}
	if authority == nil || authority.fence == nil || intent == nil || !validAuthorityPath(root) || !validOPNsenseRequest(req) {
		return nil, ErrOPNsensePermit
	}
	return newOPNsensePolicyFeed(&Store{client: intent, root: root, writer: authority.fence}, scope, leases), nil
}

func newOPNsensePolicyFeed(store *Store, scope domain.NodeRecoveryScope, leases []domain.OPNsenseRuleLease) *OPNsenseNodeFeed {
	key, _ := opnsenseAssignmentKeys(store.root, scope, "")
	_, watermark := opnsenseReceiptKeys(store.root, scope, "")
	return &OPNsenseNodeFeed{store: store, scope: scope, leases: slices.Clone(leases), current: key, watermark: watermark}
}

// Read returns one candidate from the exact provisioned scope. A malformed or
// unprovable watermark leaves the scope uncertain. Native execution still
// rechecks the complete assignment and readiness dependencies.
func (f *OPNsenseNodeFeed) Read(ctx context.Context) (OPNsenseNodeCursor, error) {
	var empty OPNsenseNodeCursor
	if ctx == nil {
		return empty, ErrOPNsensePermit
	}
	s := f.store
	reply, err := s.txn(ctx).Then(clientv3.OpGet(f.current), clientv3.OpGet(f.watermark)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil || reply.Header.Revision <= 0 || reply.Header.Revision == math.MaxInt64 {
		return empty, ErrOPNsensePermit
	}
	current, installed := rows[0], rows[1]
	cursor := OPNsenseNodeCursor{Revision: reply.Header.Revision}
	if current == nil && installed == nil {
		return cursor, nil
	}
	row, valid := decodeOPNsenseRecord(current, f.scope)
	p := row.Permit
	if !valid || !activeOPNsensePermitScope(p, s.writer.head) || len(f.leases) != 0 && !slices.Equal(f.leases, p.Leases) ||
		installed == nil && p.ExpectedCurrentRevision != 0 {
		return empty, ErrOPNsensePermit
	}
	conditions := []clientv3.Cmp{recordCondition(f.current, current), recordCondition(f.watermark, installed)}
	if installed != nil {
		receipt, valid := decodeOPNsenseReceipt(installed, s.writer.head, f.scope)
		baseline := receipt.Installation.Permit
		cursor.Confirmed = reflect.DeepEqual(baseline, p)
		if !valid || !cursor.Confirmed && !opnsenseReceiptPrecedes(baseline, p) ||
			cursor.Confirmed && installed.ModRevision <= current.ModRevision {
			return empty, ErrOPNsensePermit
		}
		history, err := s.opnsenseReceiptHistory(ctx, baseline, installed, f.watermark)
		if err != nil {
			return empty, ErrOPNsensePermit
		}
		conditions = append(conditions, history)
	}
	_, operation := opnsenseAssignmentKeys(s.root, f.scope, p.OperationID)
	matched, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(operation)).Commit()
	if err != nil || !matched.Succeeded {
		return empty, ErrOPNsensePermit
	}
	immutable, err := transactionReads(matched.Responses, 1)
	if err != nil || !sameDurableAssignment(current, immutable[0]) {
		return empty, ErrOPNsensePermit
	}
	request := opnsensePermitRequest(p)
	cursor.Request = &request
	return cursor, nil
}

func (f *OPNsenseNodeFeed) Wait(ctx context.Context, revision int64) error {
	return waitExactRoutedKey(ctx, f.store.client, f.current, revision)
}
