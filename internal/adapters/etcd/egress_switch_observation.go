package etcd

import (
	"bytes"
	"cmp"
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

const (
	egressSwitchAlertLimit   = 256
	egressSwitchHistoryLimit = 64
)

var errEgressSwitchUnavailable = errors.New("egress switch authority unavailable")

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
	return egressSwitchAlertSequenceKeyAt(root, "", scope, planHash, group, sequence)
}

// egressSwitchAlertSequenceKeyAt qualifies the key with the writing site. The
// sequence stays first so the merged records of both sites still sort
// numerically; the site breaks ties and keeps the two sites from writing the
// same key. An empty site yields the single-site key, which stays readable.
func egressSwitchAlertSequenceKeyAt(root, site string, scope domain.NodeRecoveryScope, planHash, group string, sequence uint64) string {
	return egressSwitchAlertKey(root, scope, planHash, group) + "/" + siteSequence(sequence, site)
}

func siteSequence(sequence uint64, site string) string {
	if site == "" {
		return fmt.Sprintf("%020d", sequence)
	}
	return fmt.Sprintf("%020d-%s", sequence, component(site))
}

// egressSwitchHistoryKey pads the sequence for the same reason as alerts: a
// lexicographic listing is then numerically ordered.
func egressSwitchHistoryKey(root string, scope domain.NodeRecoveryScope, planHash, group string, sequence uint64) string {
	return egressSwitchHistoryKeyAt(root, "", scope, planHash, group, sequence)
}

func egressSwitchHistoryKeyAt(root, site string, scope domain.NodeRecoveryScope, planHash, group string, sequence uint64) string {
	return egressSwitchObservationKey(root, scope, planHash, group) + "/history/" + siteSequence(sequence, site)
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
	// The retained history is read with the latest record. The observation
	// key's compare-and-swap serializes writers, so the window cannot change
	// before the commit that prunes against it.
	prefix := egressSwitchObservationKey(s.root, signer.Scope, o.PlanHash, o.GroupID) + "/history/"
	record, found, history, err := s.readEgressSwitchRecordWith(ctx, key, &previous, latestEgressSwitchHistory(prefix))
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
	// Every accepted observation also becomes a history entry.
	ops := []clientv3.Op{clientv3.OpPut(key, string(raw)),
		clientv3.OpPut(egressSwitchHistoryKeyAt(s.root, s.site, signer.Scope, o.PlanHash, o.GroupID, o.Sequence), string(raw))}
	if kvs := history; len(kvs) >= egressSwitchHistoryLimit {
		// The new entry is the newest, so keep the newest limit-1 existing ones.
		ops = append(ops, clientv3.OpDelete(prefix, clientv3.WithRange(string(kvs[egressSwitchHistoryLimit-2].Key))))
	}
	committed, err := s.txn(ctx).If(recordCondition(key, record)).Then(ops...).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return errEgressSwitchUnavailable
	}
	return nil
}

func latestEgressSwitchHistory(prefix string) clientv3.Op {
	return clientv3.OpGet(prefix, clientv3.WithPrefix(), clientv3.WithLimit(egressSwitchHistoryLimit),
		clientv3.WithSort(clientv3.SortByKey, clientv3.SortDescend))
}

// EgressSwitchHistory returns the retained authorized switches of one group,
// newest first.
func (s *Store) EgressSwitchHistory(ctx context.Context, scope domain.NodeRecoveryScope, planHash, group string) ([]domain.EgressSwitchObservation, error) {
	if s == nil || s.writer == nil || ctx == nil || len(planHash) != 64 || len(group) != 16 {
		return nil, domain.ErrEgressSwitch
	}
	signer, found := s.writer.head.routedSigner(scope)
	if !found {
		return nil, domain.ErrEgressSwitch
	}
	reply, err := s.txn(ctx).Then(latestEgressSwitchHistory(egressSwitchObservationKey(s.root, scope, planHash, group) + "/history/")).Commit()
	if err != nil {
		return nil, err
	}
	var history []domain.EgressSwitchObservation
	seen := map[string]struct{}{}
	for _, row := range reply.Responses[0].GetResponseRange().Kvs {
		var signed domain.SignedEgressSwitchObservation
		if !canonicalEgressSwitchRecord(row.Value, &signed) || signed.Verify(signer) != nil {
			return nil, domain.ErrEgressSwitch
		}
		// Both sites may hold the same signed record when the node reported it to
		// each; the merged history shows it once.
		if !firstSwitchRecord(seen, signed.Observation.Sequence, row.Value) {
			continue
		}
		history = append(history, signed.Observation)
	}
	return history, nil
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
		return err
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
	if candidate, ok := group.CandidateOf(o.ToPosition); !ok || candidate.EgressID != o.ToEgressID {
		return domain.ErrEgressSwitch
	}
	return nil
}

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
	return s.readEgressSwitchPlanWindow(ctx, scope)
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
	key := egressSwitchAlertSequenceKeyAt(s.root, s.site, signer.Scope, a.PlanHash, a.GroupID, a.Sequence)
	guard := egressSwitchAlertKey(s.root, signer.Scope, a.PlanHash, a.GroupID)
	prefix := guard + "/"
	reply, err := s.txn(ctx).Then(clientv3.OpGet(guard), clientv3.OpGet(key), latestEgressSwitchAlerts(prefix)).Commit()
	if err != nil {
		return err
	}
	rows, err := transactionReads(reply.Responses[:2], 2)
	if err != nil {
		return err
	}
	previous := rows[1]
	if previous != nil && !bytes.Equal(previous.Value, raw) {
		return domain.ErrEgressSwitch
	}
	latest := reply.Responses[2].GetResponseRange().Kvs
	// The guard serializes insertion and pruning for this plan and group.
	// Range deletion also removes older alerts written before retention was
	// enforced. The retained range and insertion key never overlap.
	ops := []clientv3.Op{clientv3.OpPut(guard, "1")}
	keepFrom := prefix
	if len(latest) == egressSwitchAlertLimit {
		keepFrom = string(latest[egressSwitchAlertLimit-1].Key)
		if previous == nil && key > keepFrom {
			keepFrom = min(key, string(latest[egressSwitchAlertLimit-2].Key))
		}
		ops = append(ops, clientv3.OpDelete(prefix, clientv3.WithRange(keepFrom)))
	}
	if previous == nil && key >= keepFrom {
		ops = append(ops, clientv3.OpPut(key, string(raw)))
	}
	committed, err := s.txn(ctx).If(recordCondition(guard, rows[0])).Then(ops...).Commit()
	if err != nil {
		return err
	}
	if !committed.Succeeded {
		return errEgressSwitchUnavailable
	}
	return nil
}

func latestEgressSwitchAlerts(prefix string) clientv3.Op {
	return clientv3.OpGet(prefix, clientv3.WithPrefix(), clientv3.WithLimit(egressSwitchAlertLimit),
		clientv3.WithSort(clientv3.SortByKey, clientv3.SortDescend))
}

// verifyEgressSwitchAlertAgainstPlan checks an alert against the plan window
// and the candidates it names.
func (s *Store) verifyEgressSwitchAlertAgainstPlan(ctx context.Context, scope domain.NodeRecoveryScope,
	a domain.EgressSwitchAlert,
) error {
	plans, err := s.egressSwitchPlans(ctx, scope)
	if err != nil {
		return err
	}
	program, found := plans[a.PlanHash]
	if !found {
		return domain.ErrEgressSwitch
	}
	group, ok := compiler.LinuxSelectorGroupOf(program, a.GroupID)
	if !ok {
		return domain.ErrEgressSwitch
	}
	if candidate, ok := group.CandidateOf(a.Position); !ok || candidate.EgressID != a.EgressID {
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
	row, found, _, err := s.readEgressSwitchRecordWith(ctx, key, out)
	return row, found, err
}

// readEgressSwitchRecordWith reads the record and, in the same transaction, one
// extra range whose keys it returns.
func (s *Store) readEgressSwitchRecordWith(ctx context.Context, key string, out any, extra ...clientv3.Op) (*mvccpb.KeyValue, bool, []*mvccpb.KeyValue, error) {
	reply, err := s.txn(ctx).Then(append([]clientv3.Op{clientv3.OpGet(key)}, extra...)...).Commit()
	if err != nil {
		return nil, false, nil, err
	}
	rows, err := transactionReads(reply.Responses[:1], 1)
	if err != nil {
		return nil, false, nil, errEgressSwitchUnavailable
	}
	var more []*mvccpb.KeyValue
	if len(extra) != 0 {
		more = reply.Responses[1].GetResponseRange().Kvs
	}
	row := rows[0]
	if row == nil {
		return nil, false, more, nil
	}
	if !durableAuthRecord(row, maxRoutedReceipt) {
		return nil, false, nil, errEgressSwitchUnavailable
	}
	// Switch evidence carries probe timestamps as RFC 3339 strings inside
	// time.Time fields, so the strict shape decoder used for intent records
	// would reject it. Require a canonical round-trip instead: no unknown,
	// duplicate or non-canonical field survives it.
	if !canonicalEgressSwitchRecord(row.Value, out) {
		return nil, false, nil, errEgressSwitchUnavailable
	}
	return row, true, more, nil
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
	// The newest history entry is read too: this site holds the latest record
	// only for nodes that reported to it, while the history merges both sites.
	// A single-site deployment keeps the exact previous reads.
	ops := []clientv3.Op{clientv3.OpGet(key), latestEgressSwitchAlerts(egressSwitchAlertKey(s.root, scope, planHash, group) + "/")}
	if s.site != "" {
		ops = append(ops, clientv3.OpGet(key+"/history/", clientv3.WithPrefix(), clientv3.WithLimit(1), clientv3.WithSort(clientv3.SortByKey, clientv3.SortDescend)))
	}
	reply, err := s.txn(ctx).Then(ops...).Commit()
	if err != nil {
		return observation, nil, err
	}
	rows, err := transactionReads(reply.Responses[:1], 1)
	if err != nil {
		return observation, nil, domain.ErrEgressSwitch
	}
	signer, _ := s.writer.head.routedSigner(scope)
	found := rows[0] != nil
	if found && (!canonicalEgressSwitchRecord(rows[0].Value, &observation) || observation.Verify(signer) != nil) {
		return domain.SignedEgressSwitchObservation{}, nil, domain.ErrEgressSwitch
	}
	for _, row := range reply.Responses[2:] {
		for _, row := range row.GetResponseRange().Kvs {
			var merged domain.SignedEgressSwitchObservation
			if !canonicalEgressSwitchRecord(row.Value, &merged) || merged.Verify(signer) != nil {
				return domain.SignedEgressSwitchObservation{}, nil, domain.ErrEgressSwitch
			}
			if !found || merged.Observation.Sequence > observation.Observation.Sequence {
				observation, found = merged, true
			}
		}
	}
	if !found {
		return observation, nil, nil
	}
	seenAlerts := map[string]struct{}{}
	for _, row := range reply.Responses[1].GetResponseRange().Kvs {
		var alert domain.SignedEgressSwitchAlert
		if !canonicalEgressSwitchRecord(row.Value, &alert) || alert.Verify(signer) != nil {
			return domain.SignedEgressSwitchObservation{}, nil, domain.ErrEgressSwitch
		}
		if !firstSwitchRecord(seenAlerts, alert.Alert.Sequence, row.Value) {
			continue
		}
		alerts = append(alerts, alert)
	}
	slices.SortFunc(alerts, func(a, b domain.SignedEgressSwitchAlert) int {
		return cmp.Compare(a.Alert.Sequence, b.Alert.Sequence)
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
	plans, err := s.egressSwitchPlans(ctx, scope)
	if err != nil {
		return err
	}
	program, found := plans[conflict.PlanHash]
	if !found {
		return domain.ErrEgressSwitch
	}
	if _, ok := compiler.LinuxSelectorGroupOf(program, conflict.GroupID); !ok {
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
		return errEgressSwitchUnavailable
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
// whether a conflict matches the latest authorized evidence.
type EgressSwitchStatus struct {
	Authorized  bool                                 `json:"authorized"`
	Observation domain.SignedEgressSwitchObservation `json:"observation,omitempty"`
	Alerts      []domain.SignedEgressSwitchAlert     `json:"alerts,omitempty"`
	Conflicts   []domain.SignedEgressSwitchConflict  `json:"conflicts,omitempty"`
	// UnresolvedDrift lists the conflicts that disagree with the latest authorized evidence.
	UnresolvedDrift []domain.SignedEgressSwitchConflict `json:"unresolvedDrift,omitempty"`
	// AuthorizedSwitch reports that the latest record is an approved local
	// choice rather than external drift.
	AuthorizedSwitch bool `json:"authorizedSwitch"`
}

// EgressSwitchGroupStatus combines the authorized records with the conflicts,
// so a caller can display one group as an authorized local switch or as
// external drift. A conflict whose native position matches the latest
// authorized observation is resolved.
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
		if status.Authorized && conflict.Conflict.ObservedPosition == observation.Observation.ToPosition &&
			conflict.Conflict.ObservedBlocked == observation.Observation.Blocked {
			continue
		}
		status.UnresolvedDrift = append(status.UnresolvedDrift, conflict)
	}
	return status, nil
}

// firstSwitchRecord reports whether the record (identified by its sequence and
// exact bytes) has not been seen yet. Records of one node carry the node's own
// sequence, so a record both sites stored is the same record.
func firstSwitchRecord(seen map[string]struct{}, sequence uint64, raw []byte) bool {
	id := fmt.Sprintf("%d/%s", sequence, digestBytes(raw))
	if _, dup := seen[id]; dup {
		return false
	}
	seen[id] = struct{}{}
	return true
}
