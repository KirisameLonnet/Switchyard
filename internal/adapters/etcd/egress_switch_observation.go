package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// Egress switch records are evidence about a node's authorized local choice.
// They never write intent: this store only appends observations under the
// node's own namespace and reads them for the console and the drift check.

// ErrEgressSwitchExpired reports a record that arrived after a strictly newer
// one. It is a successful, no-op delivery: the node is not at fault and must
// not retry or dead-letter the record.
type expiredEgressSwitchRecordError struct{}

func (expiredEgressSwitchRecordError) Error() string {
	return "egress switch record is older than the stored one"
}

// ExpiredEgressSwitchRecord lets the receipt service acknowledge the delivery
// as a successful no-op.
func (expiredEgressSwitchRecordError) ExpiredEgressSwitchRecord() bool { return true }

var ErrEgressSwitchExpired error = expiredEgressSwitchRecordError{}

// egressSwitchPlanWindow is how many recently published plans a record may
// still name. A node reports a switch it decided just before a new plan was
// published, so accepting only the current plan would dead-letter a valid
// observation (the "just replaced plan" defect).
const egressSwitchPlanWindow = 4

func egressSwitchObservationKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	return root + "/tenants/" + component(scope.TenantID) + "/nodes/" + component(scope.NodeID) +
		"/namespaces/" + component(scope.NamespaceID) + "/egress-switch/" + component(planHash) + "/" + component(group)
}

func egressSwitchAlertKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	return egressSwitchObservationKey(root, scope, planHash, group) + "/alerts"
}

// egressSwitchAlertSequenceKey pads the sequence so a lexicographic listing is
// numerically ordered: without it the newest alert would sort before older ones
// and a bounded read would return the wrong records.
func egressSwitchAlertSequenceKey(root string, scope domain.NodeRecoveryScope, planHash, group string, sequence uint64) string {
	return egressSwitchAlertKey(root, scope, planHash, group) + "/" + fmt.Sprintf("%020d", sequence)
}

func egressSwitchConflictKey(root string, scope domain.NodeRecoveryScope, planHash, group string) string {
	return egressSwitchObservationKey(root, scope, planHash, group) + "/conflict"
}

// RecordEgressSwitchObservation stores one authorized local switch. The record is
// the group's absolute state, so a lost, retired or coalesced predecessor
// cannot invalidate it: only the sequence must advance, and an older sequence is
// an expired no-op instead of an error.
func (s *Store) RecordEgressSwitchObservation(ctx context.Context, signed domain.SignedEgressSwitchObservation) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	o := signed.Observation
	signer, found := s.writer.head.routedSigner(domain.NodeRecoveryScope{TenantID: o.TenantID, NodeID: o.NodeID, NamespaceID: o.NamespaceID})
	if !found || signed.Verify(signer) != nil {
		return domain.ErrEgressSwitch
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrEgressSwitch
	}
	if err := s.verifyEgressSwitchAgainstPlan(ctx, signer.Scope, o); err != nil {
		return err
	}
	key := egressSwitchObservationKey(s.root, signer.Scope, o.PlanHash, o.GroupID)
	var previous domain.SignedEgressSwitchObservation
	record, found, err := s.readEgressSwitchRecord(ctx, key, &previous)
	if err != nil {
		return err
	}
	if found {
		if bytes.Equal(record.Value, raw) {
			return nil
		}
		if o.Sequence < previous.Observation.Sequence {
			return ErrEgressSwitchExpired
		}
		if o.Sequence == previous.Observation.Sequence {
			return domain.ErrEgressSwitch
		}
	}
	committed, err := s.txn(ctx).If(recordCondition(key, record)).Then(clientv3.OpPut(key, string(raw))).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return domain.ErrEgressSwitch
	}
	return nil
}

// verifyEgressSwitchAgainstPlan proves one authorized switch names a candidate
// of a plan the control plane published to this node. It accepts the node's
// current plan and the most recent ones, because a switch decided just before a
// new publication is still a valid local choice.
func (s *Store) verifyEgressSwitchAgainstPlan(ctx context.Context, scope domain.NodeRecoveryScope,
	o domain.EgressSwitchObservation,
) error {
	plans, err := s.egressSwitchPlans(ctx, scope)
	if err != nil {
		// A failed plan read is an authority failure, not an invalid record:
		// the node must retry rather than dead-letter.
		return errors.Join(domain.ErrEgressSwitch, errEgressSwitchUnavailable)
	}
	program, found := plans[o.PlanHash]
	if !found {
		return domain.ErrEgressSwitch
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, o.GroupID)
	if !ok {
		return domain.ErrEgressSwitch
	}
	// The record is the group's absolute state. A blocked group names no
	// candidate, so the source fields are irrelevant and never validated.
	if o.Blocked {
		return nil
	}
	if _, ok := group.CandidateOf(o.ToPosition); !ok || group.Candidates[o.ToPosition].EgressID != o.ToEgressID {
		return domain.ErrEgressSwitch
	}
	return nil
}

// egressSwitchUnavailableError marks a storage or publication read failure so
// the receipt service can answer Unavailable instead of invalid. It is a typed
// error, not a bare sentinel, because it is joined with the invalid sentinel
// and the service must still recognize it as retryable.
type egressSwitchUnavailableError struct{}

func (egressSwitchUnavailableError) Error() string { return "egress switch authority unavailable" }

// EgressSwitchRetryable reports a failure the node must retry rather than
// dead-letter: a storage or publication read failure.
func (egressSwitchUnavailableError) EgressSwitchRetryable() bool { return true }

var errEgressSwitchUnavailable error = egressSwitchUnavailableError{}

// egressSwitchPlans returns the node's current plan and the most recent
// published ones, keyed by plan hash. A test substitutes the resolver.
func (s *Store) egressSwitchPlans(ctx context.Context, scope domain.NodeRecoveryScope) (map[string]domain.LinuxRoutedProgram, error) {
	if s.egressPlans != nil {
		return s.egressPlans(ctx, scope)
	}
	if s.egressPlan != nil {
		planHash, program, err := s.egressPlan(ctx, scope)
		if err != nil {
			return nil, err
		}
		return map[string]domain.LinuxRoutedProgram{planHash: program}, nil
	}
	plans := make(map[string]domain.LinuxRoutedProgram, egressSwitchPlanWindow)
	currentKey, _ := routedKeys(s.root, scope.TenantID, scope.NodeID, scope.NamespaceID, "")
	reply, err := s.txn(ctx).Then(clientv3.OpGet(currentKey)).Commit()
	if err != nil {
		return nil, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil || rows[0] == nil {
		return nil, domain.ErrEgressSwitch
	}
	current, valid := decodeRoutedRecord(rows[0], scope.TenantID, scope.NodeID, scope.NamespaceID)
	if !valid {
		return nil, domain.ErrEgressSwitch
	}
	plans[current.Permit.PlanHash] = current.Artifact.Plan.Program
	// Older publications stay readable under the tenant's routed-operations
	// prefix; only the most recent window is consulted.
	prefix := s.root + "/tenants/" + component(scope.TenantID) + "/routed-operations/"
	history, err := s.txn(ctx).Then(clientv3.OpGet(prefix, clientv3.WithPrefix(),
		clientv3.WithLimit(int64(egressSwitchPlanWindow)*4), clientv3.WithSort(clientv3.SortByKey, clientv3.SortDescend))).Commit()
	if err != nil {
		return nil, err
	}
	for _, row := range history.Responses[0].GetResponseRange().Kvs {
		previous, ok := decodeRoutedRecord(row, scope.TenantID, scope.NodeID, scope.NamespaceID)
		if !ok || previous.Permit.PlanHash == current.Permit.PlanHash {
			continue
		}
		plans[previous.Permit.PlanHash] = previous.Artifact.Plan.Program
		if len(plans) >= egressSwitchPlanWindow {
			break
		}
	}
	return plans, nil
}

// RecordEgressSwitchAlert appends one alert. Alerts are keyed by a padded
// sequence so the records sort numerically and a bounded read returns the
// newest ones.
func (s *Store) RecordEgressSwitchAlert(ctx context.Context, signed domain.SignedEgressSwitchAlert) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	a := signed.Alert
	signer, found := s.writer.head.routedSigner(domain.NodeRecoveryScope{TenantID: a.TenantID, NodeID: a.NodeID, NamespaceID: a.NamespaceID})
	if !found || signed.Verify(signer) != nil {
		return domain.ErrEgressSwitch
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrEgressSwitch
	}
	// An alert is validated against the same plan window as a switch, so a
	// fault observed across a publication is still recorded.
	if err := s.verifyEgressSwitchAlertAgainstPlan(ctx, signer.Scope, a); err != nil {
		return err
	}
	key := egressSwitchAlertSequenceKey(s.root, signer.Scope, a.PlanHash, a.GroupID, a.Sequence)
	var previous domain.SignedEgressSwitchAlert
	record, found, err := s.readEgressSwitchRecord(ctx, key, &previous)
	if err != nil {
		return err
	}
	if found && bytes.Equal(record.Value, raw) {
		return nil
	}
	if found {
		return domain.ErrEgressSwitch
	}
	committed, err := s.txn(ctx).If(recordCondition(key, record)).Then(clientv3.OpPut(key, string(raw))).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return domain.ErrEgressSwitch
	}
	return nil
}

// verifyEgressSwitchAlertAgainstPlan checks an alert against the plan window
// and the candidates it names.
func (s *Store) verifyEgressSwitchAlertAgainstPlan(ctx context.Context, scope domain.NodeRecoveryScope,
	a domain.EgressSwitchAlert,
) error {
	plans, err := s.egressSwitchPlans(ctx, scope)
	if err != nil {
		return errors.Join(domain.ErrEgressSwitch, errEgressSwitchUnavailable)
	}
	program, found := plans[a.PlanHash]
	if !found {
		return domain.ErrEgressSwitch
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, a.GroupID)
	if !ok || group.Candidates[a.Position].EgressID != a.EgressID {
		return domain.ErrEgressSwitch
	}
	return nil
}

// canonicalEgressSwitchRecord decodes and re-encodes a record, refusing anything
// that is not byte-identical after the round trip.
func canonicalEgressSwitchRecord(raw []byte, out any) bool {
	if len(raw) == 0 || len(raw) > maxRoutedReceipt || json.Unmarshal(raw, out) != nil {
		return false
	}
	canonical, err := json.Marshal(out)
	return err == nil && bytes.Equal(canonical, raw)
}

func (s *Store) readEgressSwitchRecord(ctx context.Context, key string, out any) (*mvccpb.KeyValue, bool, error) {
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return nil, false, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return nil, false, domain.ErrEgressSwitch
	}
	row := rows[0]
	if row == nil {
		return nil, false, nil
	}
	if !durableAuthRecord(row, maxRoutedReceipt) {
		return nil, false, domain.ErrEgressSwitch
	}
	// Switch evidence carries probe timestamps as RFC 3339 strings inside
	// time.Time fields, so the strict shape decoder used for intent records
	// would reject it. Require a canonical round-trip instead: no unknown,
	// duplicate or non-canonical field survives it.
	if !canonicalEgressSwitchRecord(row.Value, out) {
		return nil, false, domain.ErrEgressSwitch
	}
	return row, true, nil
}

// EgressSwitchRecords returns the latest authorized observation plus alerts for
// one group. The caller uses it for the console and for the drift comparison.
func (s *Store) EgressSwitchRecords(ctx context.Context, scope domain.NodeRecoveryScope, planHash, group string) (domain.SignedEgressSwitchObservation, []domain.SignedEgressSwitchAlert, error) {
	var observation domain.SignedEgressSwitchObservation
	var alerts []domain.SignedEgressSwitchAlert
	if s == nil || s.writer == nil || ctx == nil || len(planHash) != 64 || len(group) != 16 {
		return observation, nil, domain.ErrEgressSwitch
	}
	if _, found := s.writer.head.routedSigner(scope); !found {
		return observation, nil, domain.ErrEgressSwitch
	}
	key := egressSwitchObservationKey(s.root, scope, planHash, group)
	// Sequences are zero padded, so a descending lexicographic read returns
	// the numerically newest alerts instead of an arbitrary prefix.
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(egressSwitchAlertKey(s.root, scope, planHash, group)+"/",
		clientv3.WithPrefix(), clientv3.WithLimit(256), clientv3.WithSort(clientv3.SortByKey, clientv3.SortDescend))).Commit()
	if err != nil {
		return observation, nil, err
	}
	rows, err := transactionReads(reply.Responses[:1], 1)
	if err != nil {
		return observation, nil, domain.ErrEgressSwitch
	}
	if rows[0] == nil {
		return observation, nil, nil
	}
	signer, _ := s.writer.head.routedSigner(scope)
	if !canonicalEgressSwitchRecord(rows[0].Value, &observation) || observation.Verify(signer) != nil {
		return domain.SignedEgressSwitchObservation{}, nil, domain.ErrEgressSwitch
	}
	for _, row := range reply.Responses[1].GetResponseRange().Kvs {
		var alert domain.SignedEgressSwitchAlert
		if !canonicalEgressSwitchRecord(row.Value, &alert) || alert.Verify(signer) != nil {
			return domain.SignedEgressSwitchObservation{}, nil, domain.ErrEgressSwitch
		}
		alerts = append(alerts, alert)
	}
	slices.SortFunc(alerts, func(a, b domain.SignedEgressSwitchAlert) int {
		return int(a.Alert.Sequence) - int(b.Alert.Sequence)
	})
	return observation, alerts, nil
}

// RecordEgressSwitchConflict stores an unauthorized selector change. It is kept
// apart from authorized observations and never modifies intent: drift is
// reported, not adopted.
func (s *Store) RecordEgressSwitchConflict(ctx context.Context, signed domain.SignedEgressSwitchConflict) error {
	if s == nil || s.writer == nil || ctx == nil {
		return ErrWriterClosed
	}
	conflict := signed.Conflict
	scope := domain.NodeRecoveryScope{TenantID: conflict.TenantID, NodeID: conflict.NodeID, NamespaceID: conflict.NamespaceID}
	signer, found := s.writer.head.routedSigner(scope)
	if !found || signed.Verify(signer) != nil {
		return domain.ErrEgressSwitch
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxRoutedReceipt {
		return domain.ErrEgressSwitch
	}
	// The key names the drift itself, not the moment it was observed: one
	// sustained drift updates its latest observation instead of creating a new
	// key every round.
	key := egressSwitchConflictKey(s.root, scope, conflict.PlanHash, conflict.GroupID) + "/" + egressSwitchConflictIdentity(conflict)
	var previous domain.SignedEgressSwitchConflict
	record, found, err := s.readEgressSwitchRecord(ctx, key, &previous)
	if err != nil {
		return err
	}
	if found {
		if bytes.Equal(record.Value, raw) {
			return nil
		}
		if !sameEgressSwitchDrift(previous.Conflict, conflict) || !conflict.Time().After(previous.Conflict.Time()) {
			return domain.ErrEgressSwitch
		}
	}
	committed, err := s.txn(ctx).If(recordCondition(key, record)).Then(clientv3.OpPut(key, string(raw))).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return domain.ErrEgressSwitch
	}
	return nil
}

// egressSwitchConflictIdentity is the stable identity of one drift: the plan,
// the group, the unapproved element and the expected value. Re-observing the
// same drift must not create another record.
func egressSwitchConflictIdentity(c domain.EgressSwitchConflict) string {
	return digestBytes([]byte(c.PlanHash + "\x00" + c.GroupID + "\x00" + c.NativeDigest))
}

// sameEgressSwitchDrift compares the stable identity of two conflicts, so a
// newer observation of the same drift replaces the older one.
func sameEgressSwitchDrift(previous, next domain.EgressSwitchConflict) bool {
	return previous.PlanHash == next.PlanHash && previous.GroupID == next.GroupID &&
		previous.NativeDigest == next.NativeDigest &&
		previous.ExpectedPosition == next.ExpectedPosition && previous.ObservedPosition == next.ObservedPosition &&
		previous.ExpectedBlocked == next.ExpectedBlocked && previous.ObservedBlocked == next.ObservedBlocked
}

// EgressSwitchConflicts returns every recorded external conflict for one group
// of a plan.
func (s *Store) EgressSwitchConflicts(ctx context.Context, scope domain.NodeRecoveryScope, planHash, group string) ([]domain.SignedEgressSwitchConflict, error) {
	if s == nil || s.writer == nil || ctx == nil || len(planHash) != 64 || len(group) != 16 {
		return nil, domain.ErrEgressSwitch
	}
	key := egressSwitchConflictKey(s.root, scope, planHash, group) + "/"
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key, clientv3.WithPrefix(), clientv3.WithLimit(256))).Commit()
	if err != nil {
		return nil, err
	}
	var conflicts []domain.SignedEgressSwitchConflict
	signer, _ := s.writer.head.routedSigner(scope)
	for _, row := range reply.Responses[0].GetResponseRange().Kvs {
		var conflict domain.SignedEgressSwitchConflict
		if !canonicalEgressSwitchRecord(row.Value, &conflict) || conflict.Verify(signer) != nil {
			return nil, domain.ErrEgressSwitch
		}
		conflicts = append(conflicts, conflict)
	}
	return conflicts, nil
}

// EgressSwitchStatus is the control plane's view of one policy group: the
// latest authorized local switch (or none yet), every external conflict, and
// whether a conflict is already resolved by later evidence.
type EgressSwitchStatus struct {
	Authorized  bool                                 `json:"authorized"`
	Observation domain.SignedEgressSwitchObservation `json:"observation,omitempty"`
	Alerts      []domain.SignedEgressSwitchAlert     `json:"alerts,omitempty"`
	Conflicts   []domain.SignedEgressSwitchConflict  `json:"conflicts,omitempty"`
	// UnresolvedDrift lists the conflicts that later authorized evidence has
	// not yet matched, so a stale drift does not pile up forever.
	UnresolvedDrift []domain.SignedEgressSwitchConflict `json:"unresolvedDrift,omitempty"`
	// AuthorizedSwitch reports that the latest record is an approved local
	// choice rather than external drift.
	AuthorizedSwitch bool `json:"authorizedSwitch"`
}

// EgressSwitchGroupStatus combines the authorized records with the conflicts,
// so a caller can display one group as an authorized local switch or as
// external drift without comparing records itself. A conflict whose native
// position later matches the authorized observation is resolved.
func (s *Store) EgressSwitchGroupStatus(ctx context.Context, scope domain.NodeRecoveryScope,
	planHash, group string,
) (EgressSwitchStatus, error) {
	observation, alerts, err := s.EgressSwitchRecords(ctx, scope, planHash, group)
	if err != nil {
		return EgressSwitchStatus{}, err
	}
	conflicts, err := s.EgressSwitchConflicts(ctx, scope, planHash, group)
	if err != nil {
		return EgressSwitchStatus{}, err
	}
	status := EgressSwitchStatus{Authorized: observation.Observation.Sequence != 0, Observation: observation,
		Alerts: alerts, Conflicts: conflicts, AuthorizedSwitch: observation.Observation.Sequence != 0}
	for _, conflict := range conflicts {
		// The conflict is resolved when the authorized record now agrees with
		// it: the observed native state is the approved choice. It is
		// authorization only if the observation is at least as new.
		if status.Authorized && conflict.Conflict.ObservedPosition == observation.Observation.ToPosition &&
			conflict.Conflict.ObservedBlocked == observation.Observation.Blocked &&
			!observation.Observation.Time().Before(conflict.Conflict.Time()) {
			continue
		}
		status.UnresolvedDrift = append(status.UnresolvedDrift, conflict)
	}
	return status, nil
}
