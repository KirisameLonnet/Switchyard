package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strconv"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func routeStageGuardChangeKey(root string, target domain.RouteStageIdentity, fence uint64) string {
	return routeStageGenerationKey(root, target.Scope, fence) + "/guard-change"
}

func (s *Store) pinGuardChangeHistory(ctx context.Context, proof domain.SignedRouteStageReceipt, row *mvccpb.KeyValue) (domain.RouteStageGuardChange, clientv3.Cmp, error) {
	var change domain.RouteStageGuardChange
	if !durableAuthRecord(row, routeStageObservationLimit) || decode(row.Value, &change) != nil || !change.Valid() || !change.Matches(proof) {
		return change, clientv3.Cmp{}, domain.ErrRouteStagePermit
	}
	key := routeStageGuardChangeKey(s.root, change.Target, proof.Receipt.Permit.Assignment.Fence)
	history := key + "/history/" + strconv.FormatUint(change.Fence, 10)
	view, err := s.txn(ctx).If(recordCondition(key, row)).Then(clientv3.OpGet(history)).Commit()
	if err != nil || !view.Succeeded {
		return change, clientv3.Cmp{}, domain.ErrRouteStagePermit
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil || !sameDurableAssignment(row, rows[0]) {
		return change, clientv3.Cmp{}, domain.ErrRouteStagePermit
	}
	return change, recordCondition(history, rows[0]), nil
}

func (s *Store) pinGuardChange(ctx context.Context, supplied domain.SignedRouteStageReceipt, action string,
) (pinnedRouteStageObservation, string, error) {
	p := supplied.Receipt.Permit
	if p.Target.Stage != domain.ActivateIngress || !p.Target.SupportsRouteGuard() || action != "protect" && action != "resume" {
		return pinnedRouteStageObservation{}, "", domain.ErrRouteStagePermit
	}
	state, err := s.pinRouteStageObservation(ctx, p.Target, p.OperationID, action == "resume")
	raw, encodeErr := json.Marshal(supplied)
	if err != nil || encodeErr != nil || !bytes.Equal(raw, state.confirmed.Value) {
		return pinnedRouteStageObservation{}, "", domain.ErrRouteStagePermit
	}
	if action == "resume" {
		return state, "", nil
	}
	seen := map[string]domain.RouteStagePin{}
	var conflict string
	for _, pin := range p.Prerequisites {
		digest, err := s.pinGuardDependencyConflict(ctx, p.Assignment, pin, seen, &state.checks)
		if err != nil {
			return pinnedRouteStageObservation{}, "", err
		}
		if conflict == "" {
			conflict = digest
		}
	}
	if p.Assignment.PFContinuation != (domain.PFRouteContinuation{}) {
		retained, err := s.pinPFContinuationGuardConflict(ctx, p.Assignment, &state.checks)
		if err != nil {
			return pinnedRouteStageObservation{}, "", err
		}
		if conflict == "" {
			conflict = retained
		}
	}
	if conflict == "" {
		return state, "", domain.ErrRouteStageNotIssued
	}
	return state, conflict, nil
}

// Inspect immutable pins and current assignments without treating expiration
// or missing observations as a conflict. Every traversed row is fenced again
// in the authorization transaction.
func (s *Store) pinGuardDependencyConflict(ctx context.Context, local domain.RouteStageAssignment, pin domain.RouteStagePin,
	seen map[string]domain.RouteStagePin, checks *routedDependencyChecks,
) (string, error) {
	if previous, exists := seen[pin.Identity.StepID]; exists {
		if previous != pin {
			return "", s.pinEarlierPFHold(ctx, previous, pin, checks)
		}
		return "", nil
	}
	if len(seen) >= 128 {
		return "", domain.ErrRouteStagePermit
	}
	seen[pin.Identity.StepID] = pin
	key := routeStageReadyKey(s.root, pin.Identity, pin.AssignmentFence)
	view, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
	if err != nil {
		return "", err
	}
	rows, err := transactionReads(view.Responses, 1)
	if err != nil {
		return "", domain.ErrRouteStagePermit
	}
	proof, valid := readSignedRouteStage(rows[0], s.writer.head)
	p := proof.Receipt.Permit
	if !valid || p.Target != pin.Identity || p.Assignment.Release != local.Release ||
		p.Target.Scope.TenantID != local.Scope.TenantID || p.Assignment.Fence != pin.AssignmentFence {
		return "", domain.ErrRouteStagePermit
	}
	current := domain.RouteStagePin{Identity: p.Target, AssignmentFence: p.Assignment.Fence, AttemptFence: p.AttemptFence,
		ReadyRevision: rows[0].ModRevision, ReceiptDigest: digestBytes(rows[0].Value)}
	if current != pin {
		if err := s.pinEarlierPFHold(ctx, current, pin, checks); err != nil {
			return "", err
		}
	}
	seen[pin.Identity.StepID] = current
	state, err := s.pinRouteStageObservation(ctx, p.Target, p.OperationID, false)
	if err != nil || !sameDurableAssignment(rows[0], state.confirmed) {
		return "", domain.ErrRouteStagePermit
	}
	checks.add(state.checks)
	var found string
	if p.Target.Scope != local.Scope && state.conflict != nil {
		_, valid := readRouteStageConflict(state.conflict, state.confirmed, proof, s.writer.head)
		if !valid {
			return "", domain.ErrRouteStageConflict
		}
		history, err := s.pinRouteStageConflictHistory(ctx, state.conflictKey, state.conflict)
		if err != nil {
			return "", err
		}
		checks.conditions = append(checks.conditions, history)
		found = digestBytes(state.conflict.Value)
	}
	for _, next := range p.Prerequisites {
		digest, err := s.pinGuardDependencyConflict(ctx, local, next, seen, checks)
		if err != nil {
			return "", err
		}
		if found == "" {
			found = digest
		}
	}
	return found, nil
}

func (s *Store) PrepareRouteStageGuardChange(ctx context.Context, proof domain.SignedRouteStageReceipt, action string,
) (domain.RouteStageGuardChange, []byte, error) {
	var empty domain.RouteStageGuardChange
	for range routeStageCompareAttempts {
		state, conflict, err := s.pinGuardChange(ctx, proof, action)
		if err != nil {
			return empty, nil, err
		}
		key := routeStageGuardChangeKey(s.root, proof.Receipt.Permit.Target, proof.Receipt.Permit.Assignment.Fence)
		view, err := s.txn(ctx).Then(clientv3.OpGet(key)).Commit()
		if err != nil {
			return empty, nil, err
		}
		rows, err := transactionReads(view.Responses, 1)
		if err != nil {
			return empty, nil, domain.ErrRouteStagePermit
		}
		var previous domain.RouteStageGuardChange
		fence := uint64(1)
		if rows[0] != nil {
			if !durableAuthRecord(rows[0], routeStageObservationLimit) || decode(rows[0].Value, &previous) != nil ||
				!previous.Valid() || !previous.Matches(proof) || previous.Fence == math.MaxUint64 {
				return empty, nil, domain.ErrRouteStagePermit
			}
			fence = previous.Fence + 1
		} else if action == "resume" {
			return empty, nil, domain.ErrRouteStagePermit
		}
		now := time.Now().UTC()
		digest, _ := proof.Digest()
		change := domain.RouteStageGuardChange{SchemaVersion: domain.RouteStageGuardChangeVersion,
			Target: proof.Receipt.Permit.Target, ReceiptDigest: digest, Fence: fence, Action: action, ConflictDigest: conflict,
			IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(45 * time.Second).Format(time.RFC3339Nano)}
		if previous.ValidAt(now) && previous.Action == action && previous.ConflictDigest == conflict {
			change = previous
		}
		raw, _ := json.Marshal(change)
		conditions := append(state.checks.conditions, recordCondition(key, rows[0]))
		var writes []clientv3.Op
		if change == previous {
			writes = []clientv3.Op{clientv3.OpGet(key)}
		} else {
			history := key + "/history/" + strconv.FormatUint(change.Fence, 10)
			conditions = append(conditions, recordCondition(history, nil))
			writes = []clientv3.Op{clientv3.OpPut(key, string(raw)), clientv3.OpPut(history, string(raw))}
		}
		if !state.checks.fresh() {
			return empty, nil, domain.ErrRouteStagePermit
		}
		conditions, err = compactGuardComparisons(conditions)
		if err != nil {
			return empty, nil, err
		}
		written, err := s.txn(ctx).If(conditions...).Then(writes...).Commit()
		if err != nil {
			return empty, nil, err
		}
		if written.Succeeded && state.checks.fresh() {
			return change, state.artifact, nil
		}
	}
	return empty, nil, domain.ErrRouteStagePermit
}

func (s *Store) ClaimRouteStageGuardChange(ctx context.Context, proof domain.SignedRouteStageReceipt,
	change domain.RouteStageGuardChange,
) ([]byte, error) {
	if !change.ValidAt(time.Now()) || !change.Matches(proof) {
		return nil, domain.ErrRouteStagePermit
	}
	state, conflict, err := s.pinGuardChange(ctx, proof, change.Action)
	if err != nil || conflict != change.ConflictDigest {
		return nil, domain.ErrRouteStagePermit
	}
	key := routeStageGuardChangeKey(s.root, change.Target, proof.Receipt.Permit.Assignment.Fence)
	history := key + "/history/" + strconv.FormatUint(change.Fence, 10)
	raw, _ := json.Marshal(change)
	conditions := append(state.checks.conditions, clientv3.Compare(clientv3.Value(key), "=", string(raw)),
		clientv3.Compare(clientv3.LeaseValue(key), "=", 0))
	conditions, err = compactGuardComparisons(conditions)
	if err != nil {
		return nil, err
	}
	view, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(key), clientv3.OpGet(history)).Commit()
	if err != nil || !view.Succeeded || !state.checks.fresh() || !change.ValidAt(time.Now()) {
		return nil, domain.ErrRouteStagePermit
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil || !sameDurableAssignment(rows[0], rows[1]) {
		return nil, domain.ErrRouteStagePermit
	}
	return state.artifact, nil
}

// Shared publication and ancestor pins recur in the dependency traversal.
// Remove only byte-identical predicates, preserving different expectations
// for a key so a changing snapshot cannot become an accepted transaction.
func compactGuardComparisons(input []clientv3.Cmp) ([]clientv3.Cmp, error) {
	seen := make(map[string]bool, len(input))
	result := make([]clientv3.Cmp, 0, len(input))
	for _, condition := range input {
		encoded, err := (*etcdserverpb.Compare)(&condition).Marshal()
		if err != nil {
			return nil, domain.ErrRouteStagePermit
		}
		key := string(encoded)
		if !seen[key] {
			seen[key] = true
			result = append(result, condition)
		}
	}
	return result, nil
}
