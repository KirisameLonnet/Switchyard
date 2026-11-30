package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"slices"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// PendingGrantRecovery provides independently authenticated inputs for the
// private migration operations while the recorded authority stays closed.
type PendingGrantRecovery struct {
	Reservation RecoveryReservation
	Grants      RecoveryGrants
	Identity    IdentityCheckpoint

	maintenance *WriterMaintenance
	conditions  []clientv3.Cmp
}

func (m *WriterMaintenance) OpenPendingGrantRecovery(ctx context.Context, recoveryID string, target RecoveryTarget) (*PendingGrantRecovery, error) {
	checkpoint, err := m.ReadIdentityCheckpoint(ctx, target.IntentRoot)
	if err != nil {
		return nil, err
	}
	nodes, conditions, err := m.confirmRecoverySources(ctx, target.IntentRoot, recoveryID)
	if err != nil {
		return nil, err
	}
	key := m.successorKey()
	index := m.authority.key + "/reserved-epochs/" + component(target.Epoch)
	manifestKey := key + "/authorization"
	issued := writerEpochKey(m.authority.key, target.Epoch)
	pair, err := json.Marshal(checkpoint)
	if err != nil {
		return nil, ErrRecoveryReservation
	}
	identityKey := m.identityCheckpointKey()
	conditions = append(conditions,
		clientv3.Compare(clientv3.Version(issued), "=", 0),
		clientv3.Compare(clientv3.Version(identityKey), "=", 1),
		clientv3.Compare(clientv3.Value(identityKey), "=", string(pair)),
		clientv3.Compare(clientv3.LeaseValue(identityKey), "=", 0))
	entries, err := m.readRecoveryEntries(ctx, conditions, clientv3.OpGet(key), clientv3.OpGet(index), clientv3.OpGet(manifestKey))
	if err != nil || !durableAuthRecord(entries[0], 64<<10) || !immutableKV(entries[0]) || !durableAuthRecord(entries[1], 64) ||
		!immutableKV(entries[1]) || !durableAuthRecord(entries[2], recoveryGrantsMaxBytes) || !immutableKV(entries[2]) ||
		entries[0].CreateRevision <= m.revision || entries[0].CreateRevision != entries[1].CreateRevision ||
		entries[0].CreateRevision >= entries[2].CreateRevision {
		return nil, ErrRecoveryReservation
	}
	reservationDigest := digestBytes(entries[0].Value)
	var reservation RecoveryReservation
	var plan RecoveryGrants
	if string(entries[1].Value) != reservationDigest || !decodeRecoveryReservation(entries[0].Value, &reservation) ||
		decode(entries[2].Value, &plan) != nil || reservation.Version != recoveryReservationVersion ||
		reservation.AuthorityID != m.head.AuthorityID || reservation.RecoveryID != recoveryID || reservation.PreviousEpoch != m.head.Epoch ||
		reservation.PreviousHeadDigest != m.digest || reservation.PreviousClosedRevision != m.revision ||
		reservation.IntentCheckpointDigest != checkpoint.IntentDigest || reservation.IdentityCheckpointDigest != digestBytes(pair) ||
		reservation.NodeEvidence != nodes || !m.matchesRecoveryTarget(reservation.NextHead, target, checkpoint.Identity.Origin()) ||
		plan.Version != recoveryGrantsVersion || plan.ReservationDigest != reservationDigest || plan.NextEpoch != target.Epoch ||
		!validRecoveryGrantPlan(plan, m.head.Epoch) {
		return nil, ErrRecoveryReservation
	}
	canonical, err := json.Marshal(plan)
	if err != nil || !bytes.Equal(entries[2].Value, canonical) {
		return nil, ErrRecoveryReservation
	}
	conditions = append(conditions, recordCondition(key, entries[0]), recordCondition(index, entries[1]), recordCondition(manifestKey, entries[2]))
	return &PendingGrantRecovery{Reservation: reservation, Grants: plan, Identity: checkpoint,
		maintenance: m, conditions: conditions}, nil
}

func decodeRecoveryReservation(raw []byte, reservation *RecoveryReservation) bool {
	if json.Unmarshal(raw, reservation) != nil {
		return false
	}
	canonical, err := json.Marshal(reservation)
	return err == nil && bytes.Equal(raw, canonical)
}

func (m *WriterMaintenance) matchesRecoveryTarget(next WriterHead, target RecoveryTarget, original domain.IdentityOrigin) bool {
	if !validWriterHead(next, m.authority.clusterID) || next.AuthorityID != m.head.AuthorityID || next.State != "maintenance" ||
		m.head.Generation == math.MaxUint64 || next.Generation != m.head.Generation+1 || next.Epoch != target.Epoch || next.Epoch == m.head.Epoch ||
		next.IntentRoot != m.head.IntentRoot || next.IntentRoot != target.IntentRoot ||
		next.IntentClusterID != target.IntentClusterID || next.IntentClusterID == m.head.IntentClusterID ||
		!slices.Equal(next.IntentServerKeys, target.IntentServerKeys) || !slices.Equal(next.WriterCertificates, []string{target.WriterCertificateDigest}) ||
		!slices.Equal(next.KratosServerKeys, target.KratosServerKeys) || !m.recoveryKratosKeysMatch(next.KratosServerKeys) ||
		!slices.Equal(next.RecoverySigners, m.head.RecoverySigners) || !slices.Equal(next.RoutedSigners, m.head.RoutedSigners) || next.IdentityOrigin == nil {
		return false
	}
	origin := *next.IdentityOrigin
	return origin.PrincipalBinding == original.PrincipalBinding && origin.Product.ClusterID != original.Product.ClusterID &&
		origin.Kratos.ClusterID != original.Kratos.ClusterID && origin.Product.Schema == original.Product.Schema && origin.Kratos.Schema == original.Kratos.Schema
}

func validRecoveryGrantPlan(plan RecoveryGrants, previousEpoch string) bool {
	if plan.Tenants == nil || len(plan.Tenants) > grantadmin.MaxRecoveryTenants {
		return false
	}
	for i, tenant := range plan.Tenants {
		before := tenant.PreviousFence
		epoch := domain.TrustedAuthEpoch{TenantID: before.TenantID, Epoch: previousEpoch, Revision: 1}
		_, err := controller.CheckActiveAuthFence(domain.ObservedAuthFence{Fence: before, Revision: 1}, epoch)
		if err != nil || i > 0 && plan.Tenants[i-1].PreviousFence.TenantID >= before.TenantID ||
			before.Generation >= math.MaxInt64 || tenant.NextGeneration != before.Generation+1 {
			return false
		}
	}
	return true
}

func (p *PendingGrantRecovery) Check(ctx context.Context) error {
	if p == nil || p.maintenance == nil {
		return ErrRecoveryReservation
	}
	_, err := p.maintenance.readRecoveryEntries(ctx, p.conditions, clientv3.OpGet(p.maintenance.successorKey()))
	if err != nil {
		return ErrRecoveryReservation
	}
	return nil
}
