package etcd

import (
	"context"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) readEgressTargetInput(ctx context.Context, request controller.AtomicCommit, target domain.EgressTargetIntent) (domain.CompilationInputs, []clientv3.Cmp, error) {
	var empty domain.CompilationInputs
	if request.EgressInputReadFence != request.AuthorizationFence {
		return empty, nil, controller.ErrAuthorizationUnknown
	}
	scope := request
	scope.ResourceID = target.Input.ResourceID
	keys := keysFor(s.root, scope, 0, "")
	key := inputsKey(keys)
	fence := inputFenceKey(key)
	auth := s.authConditions(keys, request.AuthorizationFence)
	reply, err := s.txn(ctx).If(auth...).Then(clientv3.OpGet(key), clientv3.OpGet(fence), firstInputGeneration(key)).Commit()
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return empty, nil, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(reply.Responses, 3)
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	input, err := decodeCompilationInputs(rows[0], request.TenantID, target.Input.ResourceID)
	if err != nil {
		return empty, nil, err
	}
	pins, err := s.pinCompilationInputs(ctx, key, rows[0], input.Generation, auth)
	if err != nil {
		return empty, nil, err
	}
	if rows[0] == nil {
		if rows[1] != nil || rows[2] != nil {
			return empty, nil, controller.ErrOutcomeUnknown
		}
		return empty, nil, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "stale-input", Field: "egress.input", Details: "the selected input resource is not registered"})
	}
	if !durableAuthRecord(rows[1], 128) || string(rows[1].Value) != inputFenceValue(input.Generation, rows[0].Value) {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if input.Generation != target.Input.Generation || digestBytes(rows[0].Value) != target.Input.Digest {
		return empty, nil, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "stale-input", Field: "egress.input", Details: "the selected input generation or digest changed"})
	}
	return input, append(pins, recordCondition(fence, rows[1])), nil
}

func (s *Store) readEgressTargetInterface(ctx context.Context, request controller.AtomicCommit, target domain.EgressTargetIntent) (domain.EgressInterfaceFacts, []clientv3.Cmp, error) {
	var empty domain.EgressInterfaceFacts
	if request.EgressObservationReadFence != request.AuthorizationFence {
		return empty, nil, controller.ErrAuthorizationUnknown
	}
	ref := target.Interface
	signer, found := s.writer.head.routedSigner(ref.Scope.NodeRecoveryScope)
	if !found {
		return empty, nil, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "ambiguous-identity", Field: "egress.interface", Details: "the selected native observation has no scoped signer"})
	}
	stream, err := s.readInventoryStream(ctx, inventoryKeys(s.root, ref.Scope, ref.Source), ref.Scope, ref.Source, signer)
	if err != nil {
		return empty, nil, err
	}
	confirmation, err := s.readInventoryInterfaceConfirmation(ctx, ref)
	if err != nil {
		return empty, nil, err
	}
	view := inventoryConfirmationObservation(stream, s.writer.head)
	identity, err := domain.AssessInventoryInterfaceIdentity(ref, view, confirmation.confirmation, time.Now())
	if err != nil || identity.State != domain.InventoryIdentityConfirmed || identity.Confirmation.Revision != target.ConfirmationRevision {
		return empty, nil, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "stale-input", Field: "egress.interface", Details: "a current explicit confirmation of the selected interface is required"})
	}
	var facts domain.EgressInterfaceFacts
	for _, item := range view.LastObservation.Observation.Snapshot.Interfaces {
		if item.InterfaceID == ref.InterfaceID {
			facts = domain.EgressInterfaceFacts{Reference: ref, ConfirmationRevision: target.ConfirmationRevision, NativeName: item.NativeName, NativeConfigurationID: item.NativeConfigID, AddressFamilies: item.AddressFamilies, Link: item.Link}
		}
	}
	facts, err = facts.Canonical()
	if err != nil {
		return empty, nil, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "ambiguous-identity", Field: "egress.interface", Details: "the current native interface does not declare usable address-family identity"})
	}
	conditions := append(stream.conditions, confirmation.conditions...)
	return facts, conditions, nil
}
