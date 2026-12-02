package etcd

import (
	"context"
	"encoding/json"
	"errors"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var ErrObjectLibrarySourcesConflict = errors.New("object library source generation conflict")

func objectLibrarySourcesKey(keys commitKeys) string { return keys.current + "-object-library-sources" }

// Registration uses operator credentials and the active independent writer.
// Browser candidates can only select these exact, immutable source versions.
func (s *Store) RegisterObjectLibrarySources(ctx context.Context, raw []byte) error {
	if s == nil || s.writer == nil || ctx == nil {
		return controller.ErrInvalidRequest
	}
	registration, err := compiler.ParseObjectLibrarySources(raw)
	if err != nil {
		return controller.ErrInvalidRequest
	}
	value, err := json.Marshal(registration)
	if err != nil || len(value) > maxCompilationInputs {
		return controller.ErrInvalidRequest
	}
	resource := domain.ObjectLibraryResourceID(registration.TenantID, registration.LibraryID)
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: registration.TenantID, ResourceID: resource}, 0, "")
	key, fence := objectLibrarySourcesKey(keys), inputFenceKey(objectLibrarySourcesKey(keys))
	marker := objectLibraryArchiveKey(keys)
	reply, err := s.txn(ctx).Then(clientv3.OpGet(key), firstInputGeneration(key), clientv3.OpGet(fence), clientv3.OpGet(marker)).Commit()
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(reply.Responses, 4)
	if err != nil || (rows[0] == nil) != (rows[1] == nil) || (rows[0] == nil) != (rows[2] == nil) {
		return controller.ErrOutcomeUnknown
	}
	current, err := decodeObjectLibrarySources(rows[0], registration.TenantID, registration.LibraryID)
	if err != nil {
		return err
	}
	conditions, err := s.pinCompilationInputs(ctx, key, rows[0], current.Generation, nil)
	if err != nil {
		return err
	}
	if rows[2] != nil && (!durableAuthRecord(rows[2], 128) || string(rows[2].Value) != inputFenceValue(current.Generation, rows[0].Value)) {
		return controller.ErrOutcomeUnknown
	}
	conditions = append(conditions, recordCondition(fence, rows[2]))
	if registration.Generation == current.Generation && string(value) == string(rows[0].Value) {
		return nil
	}
	if rows[3] != nil {
		return domain.ErrObjectLibraryArchived
	}
	if registration.Generation <= current.Generation || registration.Generation-current.Generation != 1 {
		return ErrObjectLibrarySourcesConflict
	}
	past := inputGenerationKey(key, registration.Generation)
	conditions = append(conditions, recordCondition(marker, nil), clientv3.Compare(clientv3.Version(past), "=", 0))
	reply, err = s.txn(ctx).If(conditions...).Then(clientv3.OpPut(key, string(value)), clientv3.OpPut(past, string(value)), clientv3.OpPut(fence, inputFenceValue(registration.Generation, value))).Commit()
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return ErrObjectLibrarySourcesConflict
	}
	return nil
}

func decodeObjectLibrarySources(kv *mvccpb.KeyValue, tenant, library string) (domain.ObjectLibrarySourcesRegistration, error) {
	if kv == nil {
		return domain.ObjectLibrarySourcesRegistration{}, nil
	}
	if !durableAuthRecord(kv, maxCompilationInputs) {
		return domain.ObjectLibrarySourcesRegistration{}, controller.ErrOutcomeUnknown
	}
	registration, err := compiler.ParseObjectLibrarySources(kv.Value)
	if err != nil || registration.TenantID != tenant || registration.LibraryID != library {
		return domain.ObjectLibrarySourcesRegistration{}, controller.ErrOutcomeUnknown
	}
	canonical, err := json.Marshal(registration)
	if err != nil || string(canonical) != string(kv.Value) {
		return domain.ObjectLibrarySourcesRegistration{}, controller.ErrOutcomeUnknown
	}
	return registration, nil
}

func (s *Store) readObjectLibrarySources(ctx context.Context, request controller.AtomicCommit, library string) (domain.Snapshot, uint64, []clientv3.Cmp, error) {
	var empty domain.Snapshot
	keys := keysFor(s.root, request, 0, "")
	key := objectLibrarySourcesKey(keys)
	auth := s.authConditions(keys, request.AuthorizationFence)
	reply, err := s.txn(ctx).If(auth...).Then(clientv3.OpGet(key), clientv3.OpGet(inputFenceKey(key)), firstInputGeneration(key)).Commit()
	if err != nil {
		return empty, 0, nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return empty, 0, nil, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(reply.Responses, 3)
	if err != nil {
		return empty, 0, nil, controller.ErrOutcomeUnknown
	}
	registration, err := decodeObjectLibrarySources(rows[0], request.TenantID, library)
	if err != nil {
		return empty, 0, nil, err
	}
	if rows[0] == nil {
		if rows[1] != nil || rows[2] != nil {
			return empty, 0, nil, controller.ErrOutcomeUnknown
		}
		// A missing registration does not authorize a source-free publish.
		// Its explicit generation also prevents stale previews when sources
		// are first registered for an address-only library.
		return empty, 0, nil, controller.ErrPlanConflict
	}
	if rows[2] == nil {
		return empty, 0, nil, controller.ErrOutcomeUnknown
	}
	if !durableAuthRecord(rows[1], 128) || string(rows[1].Value) != inputFenceValue(registration.Generation, rows[0].Value) {
		return empty, 0, nil, controller.ErrOutcomeUnknown
	}
	conditions, err := s.pinCompilationInputs(ctx, key, rows[0], registration.Generation, auth)
	if err != nil {
		return empty, 0, nil, err
	}
	conditions = append(conditions, recordCondition(inputFenceKey(key), rows[1]))
	raw, err := json.Marshal(registration.Sources)
	if err != nil {
		return empty, 0, nil, controller.ErrOutcomeUnknown
	}
	version := compiler.ObjectLibrarySourcesSnapshotVersion(request.ResourceID, registration.Generation)
	return domain.Snapshot{Kind: domain.SnapshotSources, Version: version, Digest: digestBytes(raw), Content: raw}, registration.Generation, conditions, nil
}
