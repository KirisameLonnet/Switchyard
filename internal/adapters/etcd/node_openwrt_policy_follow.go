package etcd

import (
	"bytes"
	"context"
	"math"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

type OpenWrtPolicyFeed struct {
	store     *Store
	scope     domain.NodeRecoveryScope
	leaseID   string
	current   string
	watermark string
}

type OpenWrtPolicyCursor struct {
	Revision int64
	Permit   *domain.InitialBlockPermit
	Receipt  *domain.SignedOpenWrtRoutedInstallation
}

func NewOpenWrtPolicyFeed(authority *NodeBlockAuthority, intent *clientv3.Client, root string, scope domain.NodeRecoveryScope, leaseID string) (*OpenWrtPolicyFeed, error) {
	if authority == nil || authority.fence == nil || intent == nil || !validAuthorityPath(root) ||
		!sandboxNodeID(scope.TenantID) || !sandboxNodeID(scope.NodeID) || !sandboxNodeID(scope.NamespaceID) || !sandboxNodeID(leaseID) {
		return nil, ErrBlockPermit
	}
	if _, ok := authority.fence.head.routedSigner(scope); !ok {
		return nil, ErrBlockPermit
	}
	return newScopedOpenWrtPolicyFeed(&Store{client: intent, root: root, writer: authority.fence}, scope, leaseID), nil
}

func newScopedOpenWrtPolicyFeed(store *Store, scope domain.NodeRecoveryScope, leaseID string) *OpenWrtPolicyFeed {
	_, watermark := openWrtRoutedReceiptKeys(store.root, scope, "")
	return &OpenWrtPolicyFeed{store: store, scope: scope, leaseID: leaseID, current: openWrtPolicyCurrentKey(store.root, scope), watermark: watermark}
}

// Read discovers only the configured scope. Installed state is independently
// authenticated and can still be observed after its apply permit expires.
func (f *OpenWrtPolicyFeed) Read(ctx context.Context) (OpenWrtPolicyCursor, error) {
	var empty OpenWrtPolicyCursor
	s := f.store
	reply, err := s.txn(ctx).Then(clientv3.OpGet(f.current), clientv3.OpGet(f.watermark)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil || reply.Header.Revision <= 0 || reply.Header.Revision == math.MaxInt64 {
		return empty, ErrBlockPermit
	}
	cursor := OpenWrtPolicyCursor{Revision: reply.Header.Revision}
	current, watermark := rows[0], rows[1]
	if current == nil {
		return cursor, nil
	}
	p, valid := decodeOpenWrtPolicyCurrent(current, s.writer.head, f.scope)
	if !valid || f.leaseID != "" && p.LeaseID != f.leaseID {
		return cursor, ErrBlockPermit
	}
	if watermark != nil {
		var installed domain.SignedOpenWrtRoutedInstallation
		if !durableAuthRecord(watermark, maxRoutedReceipt) || decode(watermark.Value, &installed) != nil ||
			!validOpenWrtRoutedReceipt(installed, s.writer.head, f.scope) {
			return cursor, domain.ErrOpenWrtRoutedReceipt
		}
		previous := installed.Installation.Permit
		if previous == p {
			if watermark.ModRevision <= current.ModRevision {
				return cursor, domain.ErrOpenWrtRoutedReceipt
			}
			history, _ := openWrtRoutedReceiptKeys(s.root, f.scope, p.OperationID)
			proof, err := s.txn(ctx).If(recordCondition(f.current, current), recordCondition(f.watermark, watermark)).Then(clientv3.OpGet(history)).Commit()
			if err != nil || !proof.Succeeded {
				return cursor, ErrBlockPermit
			}
			historyRows, err := transactionReads(proof.Responses, 1)
			if err != nil || !sameDurableAssignment(watermark, historyRows[0]) {
				return cursor, domain.ErrOpenWrtRoutedReceipt
			}
			cursor.Permit, cursor.Receipt = &p, &installed
			return cursor, nil
		}
		if previous.Platform != p.Platform || previous.LeaseID != p.LeaseID || previous.ReleaseResourceID != p.ReleaseResourceID ||
			previous.TargetRevision != p.PreviousRevision {
			return cursor, domain.ErrOpenWrtRoutedReceipt
		}
	} else if p.PreviousRevision != 0 {
		return cursor, domain.ErrOpenWrtRoutedReceipt
	}
	if !validBlockPermit(p, s.writer.epoch, time.Now()) {
		return cursor, nil
	}
	cursor.Permit = &p
	return cursor, nil
}

func (f *OpenWrtPolicyFeed) ReadAssignment(ctx context.Context, expected domain.InitialBlockPermit) (domain.InitialBlockAssignment, error) {
	if expected.RecoveryScope() != f.scope || f.leaseID != "" && expected.LeaseID != f.leaseID ||
		expected.TargetRevision == 0 || !sandboxNodeID(expected.OperationID) {
		return domain.InitialBlockAssignment{}, ErrBlockPermit
	}
	s := f.store
	assigned, err := s.readNodeBlockPermit(ctx, f.scope.TenantID, f.scope.NodeID, f.scope.NamespaceID,
		expected.OperationID, expected.TargetRevision, true)
	if err != nil {
		return domain.InitialBlockAssignment{}, err
	}
	if assigned.Permit != expected || len(bytes.TrimSpace(assigned.Artifact)) == 0 {
		return domain.InitialBlockAssignment{}, ErrBlockRelease
	}
	return assigned, nil
}

func (f *OpenWrtPolicyFeed) Wait(ctx context.Context, revision int64) error {
	return waitExactRoutedKey(ctx, f.store.client, f.current, revision)
}
