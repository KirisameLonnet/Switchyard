package etcd

import (
	"context"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// LookupObjectLibrarySources discovers metadata from one already authorized
// resource. It never scans other tenants or guesses a library ID from a hash.
func (s *Store) LookupObjectLibrarySources(ctx context.Context, request controller.AtomicIntentRead) (domain.ObjectLibrarySourcesRegistration, error) {
	var empty domain.ObjectLibrarySourcesRegistration
	if s == nil || s.writer == nil || ctx == nil || !domain.IsObjectLibraryResourceID(request.ResourceID) {
		return empty, controller.ErrInvalidRequest
	}
	scope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: "object-library-sources-read", AuthorizationFence: request.AuthorizationFence}
	keys := keysFor(s.root, scope, 0, "")
	key := objectLibrarySourcesKey(keys)
	auth := s.authConditions(keys, request.AuthorizationFence)
	reply, err := s.txn(ctx).If(auth...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(key), clientv3.OpGet(inputFenceKey(key)), firstInputGeneration(key)).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return empty, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(reply.Responses, 5)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !validFence(rows[0], rows[1], scope) {
		return empty, controller.ErrAuthorizationChanged
	}
	if rows[2] == nil {
		if rows[3] != nil || rows[4] != nil {
			return empty, controller.ErrOutcomeUnknown
		}
		return empty, controller.ErrIntentNotFound
	}
	if !durableAuthRecord(rows[2], maxCompilationInputs) {
		return empty, controller.ErrOutcomeUnknown
	}
	registration, err := compiler.ParseObjectLibrarySources(rows[2].Value)
	if err != nil || registration.TenantID != request.TenantID || domain.ObjectLibraryResourceID(registration.TenantID, registration.LibraryID) != request.ResourceID {
		return empty, controller.ErrOutcomeUnknown
	}
	registration, err = decodeObjectLibrarySources(rows[2], request.TenantID, registration.LibraryID)
	if err != nil || rows[4] == nil || !durableAuthRecord(rows[3], 128) || string(rows[3].Value) != inputFenceValue(registration.Generation, rows[2].Value) {
		return empty, controller.ErrOutcomeUnknown
	}
	conditions, err := s.pinCompilationInputs(ctx, key, rows[2], registration.Generation, auth)
	if err != nil {
		return empty, err
	}
	conditions = append(conditions, recordCondition(inputFenceKey(key), rows[3]))
	proof, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	state, err := transactionReads(proof.Responses, 2)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !validFence(state[0], state[1], scope) {
		return empty, controller.ErrAuthorizationChanged
	}
	if !proof.Succeeded {
		return empty, controller.ErrOutcomeUnknown
	}
	return registration, nil
}
