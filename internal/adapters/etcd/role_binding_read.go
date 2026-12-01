package etcd

import (
	"context"
	"errors"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) LookupRoleBinding(ctx context.Context, request controller.AtomicIntentRead, subject domain.RoleBindingSubject) (controller.RoleBindingRecord, error) {
	var empty controller.RoleBindingRecord
	if s == nil || s.writer == nil || ctx == nil || !subject.Valid() || subject.TenantID != request.TenantID || domain.RoleBindingResourceID(subject) != request.ResourceID {
		return empty, controller.ErrInvalidRequest
	}
	if request.AuthorizationFence.TenantID != request.TenantID || request.AuthorizationFence.AuthorityEpoch != s.writer.head.Epoch || request.AuthorizationFence.FenceRevision == 0 || request.AuthorizationFence.EpochRevision == 0 {
		return empty, controller.ErrAuthorizationUnknown
	}
	scope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: "isolated-role-binding-read", AuthorizationFence: request.AuthorizationFence}
	keys := keysFor(s.root, scope, 0, "")
	state, err := s.readAuthorityScope(ctx, scope, keys, nil, false)
	if err != nil {
		return empty, err
	}
	role, reservation := ingressSubjectKeys(s.root, request.TenantID, subject.SubjectID)
	conditions := append(s.authConditions(keys, request.AuthorizationFence), scopeConditions(keys, state)...)
	read, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(role), clientv3.OpGet(reservation)).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !read.Succeeded {
		return empty, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(read.Responses, 2)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if rows[0] == nil && rows[1] == nil {
		return empty, controller.ErrIntentNotFound
	}
	registered, err := decodeIngressSubject(rows[0], rows[1], request.TenantID, subject.SubjectID)
	if err != nil {
		return empty, err
	}
	if registered.NodeID != subject.NodeID || registered.IngressPointID != subject.IngressPointID {
		return empty, controller.ErrIntentNotFound
	}
	conditions = append(conditions, recordCondition(role, rows[0]), recordCondition(reservation, rows[1]))
	result := controller.RoleBindingRecord{ResourceID: request.ResourceID, Binding: domain.RoleBindingIntent{SchemaVersion: domain.RoleBindingIntentVersion, Subject: subject, Managed: false}}
	if state.current.Revision != 0 {
		if !state.currentPublished {
			return empty, controller.ErrOutcomeUnknown
		}
		versionKey := keysFor(s.root, scope, state.current.Revision, state.current.WorkID).version
		var version versionRecord
		for _, row := range state.references {
			if row.key == versionKey {
				if decode(row.kv.Value, &version) != nil {
					return empty, controller.ErrOutcomeUnknown
				}
			}
		}
		binding, err := compiler.ParseRoleBindingIntent(request.TenantID, version.Content)
		if err != nil || binding.Subject != subject {
			return empty, controller.ErrOutcomeUnknown
		}
		result.Revision = state.current.Revision
		result.WorkID = state.current.WorkID
		result.Digest = version.Digest
		result.Binding = binding
	}
	result.OptionsState = "unavailable"
	inputs, inputConditions, inputErr := s.readCompilationScope(ctx, scope, keys, result.Revision)
	if errors.Is(inputErr, controller.ErrAuthorizationChanged) {
		return empty, inputErr
	}
	if inputErr == nil {
		conditions = append(conditions, inputConditions...)
		result.OptionsState = "unconfigured"
		if inputs.Generation != 0 {
			result.OptionsState = "unavailable"
			facts, err := compiler.ReadLinuxAggregateBindingInputs(inputs)
			if err == nil && facts.Assignment.Subject == subject && !inputs.RoleBindingRemovalOnly {
				result.OptionsState = "ready"
				result.InputGeneration = inputs.Generation
				result.RegisteredManagement = &domain.RoleBindingManagement{Interface: facts.Assignment.Interface, ConfirmationRevision: facts.Assignment.ConfirmationRevision, Visibility: domain.SubjectAggregate,
					InternetDestinations: facts.AllowedScope.InternetDestinations, InternalDestinations: facts.AllowedScope.InternalDestinations, ManagementDestinations: facts.AllowedScope.ManagementDestinations}
			}
		}
	}
	proof, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !proof.Succeeded {
		return empty, controller.ErrAuthorizationChanged
	}
	checks, err := transactionReads(proof.Responses, 2)
	if err != nil || !validFence(checks[0], checks[1], scope) {
		return empty, controller.ErrAuthorizationChanged
	}
	return result, nil
}
