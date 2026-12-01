package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func bindingObservationKey(root string, p domain.RoleBindingPlanPermit) string {
	current, _, _, _ := bindingInstallationKeys(root, p)
	return current + "/observations/" + component(p.OperationID)
}

type bindingMeasurementPins struct {
	artifact   []byte
	conditions []clientv3.Cmp
	confirmed  *mvccpb.KeyValue
}

// pinBindingMeasurement permits measurement of the actual confirmed native
// predecessor while a newer intent is pending, without renewing execution.
func (s *Store) pinBindingMeasurement(ctx context.Context, r domain.SignedRoleBindingInstallation) (bindingMeasurementPins, error) {
	var empty bindingMeasurementPins
	if s == nil || s.writer == nil || ctx == nil {
		return empty, domain.ErrRoleBindingInstallation
	}
	p := r.Installation.Permit
	signer, ok := s.writer.head.routedSigner(p.RecoveryScope())
	if !ok || p.AuthorityEpoch != s.writer.head.Epoch || p.AuthorityGeneration != s.writer.head.Generation || r.Verify(s.writer.head.AuthorityID, signer) != nil {
		return empty, domain.ErrRoleBindingInstallation
	}
	_, operation, _, watermark := bindingInstallationKeys(s.root, p)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(watermark), clientv3.OpGet(operation)).Commit()
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return empty, err
	}
	history, err := s.pinBindingReceiptHistory(ctx, r, rows[0])
	if err != nil {
		return empty, err
	}
	a, ok := decodeBindingAssignment(rows[1])
	if !ok || !immutableKV(rows[1]) || a.Permit != p {
		return empty, domain.ErrRoleBindingInstallation
	}
	release, err := s.pinBindingReleaseHistory(ctx, p)
	if err != nil {
		return empty, err
	}
	conditions := append(history, recordCondition(watermark, rows[0]), recordCondition(operation, rows[1]))
	conditions = append(conditions, release...)
	return bindingMeasurementPins{artifact: a.Artifact, conditions: conditions, confirmed: rows[0]}, nil
}

// A historical native read requires the immutable publication but can outlive
// the current intent, its input generation and its execution permit.
func (s *Store) pinBindingReleaseHistory(ctx context.Context, p domain.RoleBindingPlanPermit) ([]clientv3.Cmp, error) {
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: p.TenantID, ResourceID: p.ResourceID}, p.TargetRevision, p.WorkID)
	names := historyKeys(keys)
	view, err := s.txn(ctx).Then(routedDependencyReads(names)...).Commit()
	if err != nil {
		return nil, err
	}
	known, err := transactionReads(view.Responses, len(names))
	if err != nil || verifyHistory(known, p.TenantID, p.ResourceID, p.TargetRevision, p.WorkID, "", "") != nil {
		return nil, domain.ErrRoleBindingInstallation
	}
	publication, valid := readPublication(known[3], p.TenantID, p.ResourceID, p.WorkID, p.TargetRevision, p.PlanHash, p.ArtifactDigest)
	if !valid || publication.InputGeneration != p.InputGeneration {
		return nil, domain.ErrRoleBindingInstallation
	}
	conditions := make([]clientv3.Cmp, 0, len(names))
	for i, key := range names {
		conditions = append(conditions, recordCondition(key, known[i]))
	}
	return conditions, nil
}

func (s *Store) ClaimRoleBindingObservation(ctx context.Context, r domain.SignedRoleBindingInstallation) ([]byte, error) {
	pins, err := s.pinBindingMeasurement(ctx, r)
	if err != nil {
		return nil, err
	}
	_, _, _, watermark := bindingInstallationKeys(s.root, r.Installation.Permit)
	checked, err := s.txn(ctx).If(pins.conditions...).Then(clientv3.OpGet(watermark)).Commit()
	if err != nil {
		return nil, err
	}
	if !checked.Succeeded {
		return nil, domain.ErrRoleBindingInstallation
	}
	return pins.artifact, nil
}

func readBindingObservation(row *mvccpb.KeyValue, r domain.SignedRoleBindingInstallation, head WriterHead) (domain.SignedRoleBindingObservation, error) {
	var sample domain.SignedRoleBindingObservation
	signer, ok := head.routedSigner(r.Installation.Permit.RecoveryScope())
	if !ok || !durableAuthRecord(row, maxRoutedReceipt) || decode(row.Value, &sample) != nil || sample.Observation.Installation != r ||
		sample.Verify(head.AuthorityID, signer) != nil {
		return sample, domain.ErrRoleBindingInstallation
	}
	raw, _ := json.Marshal(sample)
	if !bytes.Equal(raw, row.Value) {
		return sample, domain.ErrRoleBindingInstallation
	}
	return sample, nil
}

func bindingObservationFresh(o domain.RoleBindingObservation, now time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, o.ObservedAt)
	return err == nil && !at.After(now.Add(domain.RoleBindingObservationFutureSkew)) && now.Sub(at) <= domain.RoleBindingObservationMaxAge
}

func (s *Store) RecordRoleBindingObservation(ctx context.Context, signed domain.SignedRoleBindingObservation) error {
	o := signed.Observation
	pins, err := s.pinBindingMeasurement(ctx, o.Installation)
	if err != nil {
		return err
	}
	p := o.Installation.Installation.Permit
	signer, ok := s.writer.head.routedSigner(p.RecoveryScope())
	if !ok || signed.Verify(s.writer.head.AuthorityID, signer) != nil {
		return domain.ErrRoleBindingInstallation
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrRoleBindingInstallation
	}
	key := bindingObservationKey(s.root, p)
	history := key + "/history/" + digestBytes(raw)
	anchor := key + "/first"
	reply, err := s.txn(ctx).If(pins.conditions...).Then(clientv3.OpGet(key), clientv3.OpGet(history), clientv3.OpGet(key+"/history/", clientv3.WithPrefix(), clientv3.WithLimit(3)), clientv3.OpGet(anchor)).Commit()
	if err != nil {
		return err
	}
	if !reply.Succeeded {
		return domain.ErrRoleBindingInstallation
	}
	if len(reply.Responses) != 4 || reply.Header.Revision <= 0 || reply.Header.Revision == math.MaxInt64 {
		return domain.ErrRoleBindingInstallation
	}
	rows, err := transactionReads(reply.Responses[:2], 2)
	if err != nil {
		return err
	}
	conditions := append(pins.conditions, recordCondition(key, rows[0]), recordCondition(history, rows[1]))
	anchored, err := transactionReads(reply.Responses[3:], 1)
	if err != nil {
		return err
	}
	conditions = append(conditions, recordCondition(anchor, anchored[0]))
	retained := reply.Responses[2].GetResponseRange()
	if retained == nil || retained.More || retained.Count > 2 || len(retained.Kvs) > 2 {
		return domain.ErrRoleBindingInstallation
	}
	conditions = append(conditions, clientv3.Compare(clientv3.ModRevision(key+"/history/"), "<", reply.Header.Revision+1).WithPrefix())
	for _, row := range retained.Kvs {
		if _, err := readBindingObservation(row, o.Installation, s.writer.head); err != nil || !immutableKV(row) || row.CreateRevision <= pins.confirmed.ModRevision || string(row.Key) != key+"/history/"+digestBytes(row.Value) {
			return domain.ErrRoleBindingInstallation
		}
		conditions = append(conditions, recordCondition(string(row.Key), row))
	}
	if rows[0] != nil {
		if !durableAuthRecord(anchored[0], 128) || !immutableKV(anchored[0]) || !validDigest(string(anchored[0].Value)) || anchored[0].CreateRevision != rows[0].CreateRevision {
			return domain.ErrRoleBindingInstallation
		}
		old, err := readBindingObservation(rows[0], o.Installation, s.writer.head)
		if err != nil || rows[0].CreateRevision <= pins.confirmed.ModRevision {
			return domain.ErrRoleBindingInstallation
		}
		oldHistory := key + "/history/" + digestBytes(rows[0].Value)
		known, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(oldHistory)).Commit()
		if err != nil {
			return err
		}
		prior, err := transactionReads(known.Responses, 1)
		if err != nil || !known.Succeeded || !immutableKV(prior[0]) || !sameDurableAssignment(rows[0], prior[0]) {
			return domain.ErrRoleBindingInstallation
		}
		conditions = append(conditions, recordCondition(oldHistory, prior[0]))
		if rows[1] != nil {
			if !immutableKV(rows[1]) || !durableAuthRecord(rows[1], maxRoutedReceipt) || !bytes.Equal(rows[1].Value, raw) || rows[1].ModRevision > rows[0].ModRevision || rows[1].CreateRevision <= pins.confirmed.ModRevision {
				return domain.ErrRoleBindingInstallation
			}
			// Historical replay must not refresh or replace the newer sample.
			checked, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(history)).Commit()
			if err != nil {
				return err
			}
			if !checked.Succeeded {
				return domain.ErrRoleBindingInstallation
			}
			return nil
		}
		previous, _ := time.Parse(time.RFC3339Nano, old.Observation.ObservedAt)
		current, _ := time.Parse(time.RFC3339Nano, o.ObservedAt)
		if !current.After(previous) {
			return domain.ErrRoleBindingInstallation
		}
	} else {
		if rows[1] != nil || anchored[0] != nil {
			return domain.ErrRoleBindingInstallation
		}
		conditions = append(conditions, clientv3.Compare(clientv3.Version(key+"/history/"), "=", 0).WithPrefix())
	}
	if !bindingObservationFresh(o, time.Now()) {
		return domain.ErrRoleBindingInstallation
	}
	writes := []clientv3.Op{clientv3.OpPut(key, string(raw)), clientv3.OpPut(history, string(raw))}
	if rows[0] == nil {
		writes = append(writes, clientv3.OpPut(anchor, digestBytes(raw)))
	}
	if rows[0] != nil {
		previousHistory := key + "/history/" + digestBytes(rows[0].Value)
		for _, row := range retained.Kvs {
			if string(row.Key) != previousHistory {
				writes = append(writes, clientv3.OpDelete(string(row.Key)))
			}
		}
	}
	committed, err := s.txn(ctx).If(conditions...).Then(writes...).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return domain.ErrRoleBindingInstallation
	}
	return nil
}
