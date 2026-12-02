package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type egressRegistrationRecord struct {
	Record       domain.EgressRegistration `json:"record"`
	CreateDigest string                    `json:"createDigest"`
	UpdatedBy    string                    `json:"updatedBy"`
}

type egressRegistrationState struct {
	storage           egressRegistrationRecord
	keys              commitKeys
	metadata, archive string
	published         *mvccpb.KeyValue
	conditions        []clientv3.Cmp
	readScope         controller.AtomicCommit
}

func egressRegistrationMetadata(keys commitKeys) string { return keys.current + "-egress-registration" }

func (s *Store) LookupEgressRegistration(ctx context.Context, scope controller.AtomicIntentRead, revision *uint64) (domain.EgressRegistration, bool, error) {
	state, err := s.readEgressRegistration(ctx, scope)
	if err != nil || state.storage.Record.Revision == 0 {
		return domain.EgressRegistration{}, false, err
	}
	if revision == nil || *revision == state.storage.Record.Revision {
		return state.storage.Record, true, nil
	}
	if *revision == 0 || *revision > state.storage.Record.Revision {
		return domain.EgressRegistration{}, false, nil
	}
	reply, err := s.egressRegistrationTxn(ctx, state, clientv3.OpGet(inputGenerationKey(state.metadata, *revision)))
	if err != nil {
		return domain.EgressRegistration{}, false, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil || !immutableKV(rows[0]) {
		return domain.EgressRegistration{}, false, controller.ErrOutcomeUnknown
	}
	record, valid := decodeEgressRegistration(rows[0], scope)
	if !valid || record.Record.Revision != *revision || record.CreateDigest != state.storage.CreateDigest {
		return domain.EgressRegistration{}, false, controller.ErrOutcomeUnknown
	}
	return record.Record, true, nil
}

// ReserveEgressRegistration saves only observed native facts. Exact replay
// is checked before re-reading device evidence, which may now have changed.
func (s *Store) ReserveEgressRegistration(ctx context.Context, actor string, fence domain.AuthFencePreconditions, create domain.CreateEgressRegistration, allowNew bool) (domain.EgressRegistration, error) {
	var empty domain.EgressRegistration
	if !create.Valid() || !sandboxNodeID(actor) {
		return empty, controller.ErrInvalidRequest
	}
	scope := controller.AtomicIntentRead{TenantID: create.TenantID, ResourceID: create.ResourceID(actor), AuthorizationFence: fence}
	state, err := s.readEgressRegistration(ctx, scope)
	if err != nil {
		return empty, err
	}
	digest := create.RequestDigest(actor)
	if state.storage.Record.Revision != 0 {
		if digest != state.storage.CreateDigest {
			return empty, domain.ErrEgressRegistrationOperation
		}
		return state.storage.Record, nil
	}
	if state.published != nil {
		return empty, domain.ErrEgressRegistrationPublished
	}
	if !allowNew {
		return empty, controller.ErrIntentNotFound
	}
	evidence, pins, err := s.readNativeEgressSelection(ctx, create.Selection)
	if err != nil {
		return empty, err
	}
	state.conditions = append(state.conditions, pins...)
	next := egressRegistrationRecord{Record: domain.EgressRegistration{TenantID: create.TenantID, ResourceID: scope.ResourceID,
		EgressID: domain.RegisteredEgressID(create.TenantID, actor, create.OperationID), Name: create.Name, Revision: 1, Evidence: evidence}, CreateDigest: digest, UpdatedBy: actor}
	if err := s.writeEgressRegistration(ctx, state, next); err != nil {
		if err == controller.ErrPlanConflict {
			replay, retryErr := s.ReserveEgressRegistration(ctx, actor, fence, create, false)
			if retryErr != controller.ErrIntentNotFound {
				return replay, retryErr
			}
		}
		return empty, err
	}
	return next.Record, nil
}

func (s *Store) UpdateEgressRegistration(ctx context.Context, actor string, fence domain.AuthFencePreconditions, update domain.UpdateEgressRegistration) (domain.EgressRegistration, error) {
	var empty domain.EgressRegistration
	if !update.Valid() || !sandboxNodeID(actor) || update.ExpectedRevision == math.MaxUint64 {
		return empty, controller.ErrInvalidRequest
	}
	scope := controller.AtomicIntentRead{TenantID: update.TenantID, ResourceID: update.ResourceID, AuthorizationFence: fence}
	state, err := s.readEgressRegistration(ctx, scope)
	if err != nil {
		return empty, err
	}
	next := state.storage
	if next.Record.Revision == 0 {
		return empty, controller.ErrIntentNotFound
	}
	if next.Record.Revision != update.ExpectedRevision {
		return empty, controller.ErrRevisionConflict
	}
	if next.Record.Archived {
		return empty, domain.ErrEgressRegistrationArchived
	}
	if state.published != nil {
		return empty, domain.ErrEgressRegistrationPublished
	}
	if update.Archive || update.Selection != nil {
		references, guards, err := s.readEgressRegistrationReferences(ctx, state)
		if err != nil {
			return empty, err
		}
		if references.InUse() {
			return empty, domain.ErrEgressRegistrationInUse
		}
		state.conditions = append(state.conditions, guards...)
	}
	if update.Selection != nil {
		evidence, pins, err := s.readNativeEgressSelection(ctx, *update.Selection)
		if err != nil {
			return empty, err
		}
		state.conditions = append(state.conditions, pins...)
		next.Record.Evidence = evidence
	}
	if update.Name != nil {
		next.Record.Name = *update.Name
	}
	next.Record.Archived, next.UpdatedBy = update.Archive, actor
	next.Record.Revision++
	if err := s.writeEgressRegistration(ctx, state, next); err != nil {
		return empty, err
	}
	return next.Record, nil
}

func (s *Store) readEgressRegistration(ctx context.Context, scope controller.AtomicIntentRead) (egressRegistrationState, error) {
	var state egressRegistrationState
	if s == nil || s.writer == nil || ctx == nil || !domain.IsEgressTargetResourceID(scope.ResourceID) || scope.TenantID == "" {
		return state, controller.ErrInvalidRequest
	}
	fence := scope.AuthorizationFence
	if fence.TenantID != scope.TenantID || fence.AuthorityEpoch != s.writer.head.Epoch || fence.FenceRevision == 0 || fence.EpochRevision == 0 ||
		fence.FenceRevision > math.MaxInt64 || fence.EpochRevision > math.MaxInt64 {
		return state, controller.ErrAuthorizationUnknown
	}
	request := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: scope.ResourceID, ActorID: "egress-registration", AuthorizationFence: fence}
	state.keys, state.readScope = keysFor(s.root, request, 0, ""), request
	state.metadata = egressRegistrationMetadata(state.keys)
	state.archive = state.metadata + "-archived"
	state.conditions = s.authConditions(state.keys, fence)
	reply, err := s.egressRegistrationTxn(ctx, state, clientv3.OpGet(state.keys.fence), clientv3.OpGet(state.keys.epoch), clientv3.OpGet(state.metadata),
		clientv3.OpGet(state.archive), clientv3.OpGet(state.keys.current), firstInputGeneration(state.metadata))
	if err != nil {
		return egressRegistrationState{}, err
	}
	rows, err := transactionReads(reply.Responses, 6)
	if err != nil || (rows[2] == nil) != (rows[5] == nil) {
		return egressRegistrationState{}, controller.ErrOutcomeUnknown
	}
	if !validFence(rows[0], rows[1], request) {
		return egressRegistrationState{}, controller.ErrAuthorizationChanged
	}
	if rows[2] != nil {
		var valid bool
		state.storage, valid = decodeEgressRegistration(rows[2], scope)
		if !valid {
			return egressRegistrationState{}, controller.ErrOutcomeUnknown
		}
	}
	if (rows[3] != nil) != state.storage.Record.Archived || rows[3] != nil && (!immutableKV(rows[3]) || !durableAuthRecord(rows[3], 64) ||
		!validDigest(string(rows[3].Value)) || digestBytes(rows[2].Value) != string(rows[3].Value) || rows[2].ModRevision != rows[3].ModRevision || rows[4] != nil) {
		return egressRegistrationState{}, controller.ErrOutcomeUnknown
	}
	pins, err := s.pinCompilationInputs(ctx, state.metadata, rows[2], state.storage.Record.Revision, state.conditions)
	if err != nil {
		return egressRegistrationState{}, err
	}
	state.published = rows[4]
	state.conditions = append(state.conditions, pins...)
	state.conditions = append(state.conditions, recordCondition(state.archive, rows[3]), recordCondition(state.keys.current, rows[4]))
	return state, nil
}

func decodeEgressRegistration(row *mvccpb.KeyValue, scope controller.AtomicIntentRead) (egressRegistrationRecord, bool) {
	var value egressRegistrationRecord
	if !durableAuthRecord(row, maxCompilationInputs) || json.Unmarshal(row.Value, &value) != nil || !value.Record.Valid() || !sandboxNodeID(value.UpdatedBy) ||
		!validDigest(value.CreateDigest) || value.Record.TenantID != scope.TenantID || value.Record.ResourceID != scope.ResourceID {
		return value, false
	}
	encoded, err := json.Marshal(value)
	return value, err == nil && bytes.Equal(encoded, row.Value)
}

func (s *Store) writeEgressRegistration(ctx context.Context, state egressRegistrationState, record egressRegistrationRecord) error {
	if !record.Record.Valid() {
		return controller.ErrInvalidRequest
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxCompilationInputs {
		return controller.ErrInvalidRequest
	}
	version := inputGenerationKey(state.metadata, record.Record.Revision)
	state.conditions = append(state.conditions, recordCondition(version, nil))
	ops := []clientv3.Op{clientv3.OpPut(state.metadata, string(encoded)), clientv3.OpPut(version, string(encoded))}
	if record.Record.Archived {
		ops = append(ops, clientv3.OpPut(state.archive, digestBytes(encoded)))
	}
	_, err = s.egressRegistrationTxn(ctx, state, ops...)
	return err
}

func (s *Store) egressRegistrationTxn(ctx context.Context, state egressRegistrationState, operations ...clientv3.Op) (*clientv3.TxnResponse, error) {
	reply, err := s.txn(ctx).If(state.conditions...).Then(operations...).Else(clientv3.OpGet(state.keys.fence), clientv3.OpGet(state.keys.epoch)).Commit()
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if reply.Succeeded {
		return reply, nil
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if !validFence(rows[0], rows[1], state.readScope) {
		return nil, controller.ErrAuthorizationChanged
	}
	return nil, controller.ErrPlanConflict
}
