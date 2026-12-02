package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// RegisterObservedClient creates a role from an explicit signed discovery row.
// The actor and authorization preconditions come from the authenticated service.
func (s *Store) RegisterObservedClient(ctx context.Context, request domain.RegisterInventoryClient, actor string, fence domain.AuthFencePreconditions, authorization ...*domain.AuditAuthorization) (*IngressSubjectRegistration, error) {
	if ctx == nil || s == nil || s.writer == nil || !request.Valid() || !sandboxNodeID(actor) {
		return nil, controller.ErrInvalidRequest
	}
	scope := request.Scope
	if fence.TenantID != scope.TenantID || fence.AuthorityEpoch != s.writer.head.Epoch || fence.FenceRevision == 0 ||
		fence.EpochRevision == 0 || fence.FenceRevision > math.MaxInt64 || fence.EpochRevision > math.MaxInt64 {
		return nil, controller.ErrAuthorizationUnknown
	}
	operation, _ := json.Marshal([4]string{scope.TenantID, scope.NodeID, actor, request.OperationID})
	subject := IngressSubjectRegistration{
		TenantID: scope.TenantID, NodeID: scope.NodeID, IngressPointID: scope.IngressPointID,
		SubjectID: "role-" + digestBytes(operation), Alias: &request.Alias, Discovery: &request.Discovery,
	}
	if !validIngressSubject(subject) {
		return nil, controller.ErrInvalidRequest
	}
	raw, err := json.Marshal(ingressSubjectRecord{Version: ingressSubjectVersion, Subject: subject})
	if err != nil {
		return nil, controller.ErrInvalidRequest
	}
	key, reservation := ingressSubjectKeys(s.root, scope.TenantID, subject.SubjectID)
	link := s.root + "/tenants/" + component(scope.TenantID) + "/inventory/registered-clients/" + request.Discovery.CandidateID
	use := controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: scope.NodeID, ActorID: actor, AuthorizationFence: fence}
	keys := keysFor(s.root, use, 0, "")
	reads := []clientv3.Op{clientv3.OpGet(key), clientv3.OpGet(reservation), clientv3.OpGet(link)}
	readPrior := func() (*IngressSubjectRegistration, error) {
		rows, err := s.readAuthorizedWorkRanges(ctx, use, keys, nil, reads)
		if err != nil {
			return nil, err
		}
		record, reserved, association := oneWorkListRow(rows[0]), oneWorkListRow(rows[1]), oneWorkListRow(rows[2])
		if record == nil && reserved == nil && association == nil {
			return nil, nil
		}
		if record == nil || !bytes.Equal(record.Value, raw) || !immutableKV(association) ||
			association.Lease != 0 || association.CreateRevision != record.CreateRevision || string(association.Value) != subject.SubjectID {
			return nil, ErrIngressSubjectConflict
		}
		return decodeIngressSubject(record, reserved, scope.TenantID, subject.SubjectID)
	}
	if prior, err := readPrior(); prior != nil || err != nil {
		return prior, err
	}
	pinned, err := s.pinDiscoveredClient(ctx, subject)
	if err != nil {
		// A simultaneous exact submission may have won just before expiry.
		if prior, readErr := readPrior(); prior != nil || readErr != nil {
			return prior, readErr
		}
		return nil, err
	}
	conditions := append(s.authConditions(keys, fence), pinned...)
	event := domain.AuditEvent{TenantID: scope.TenantID, ResourceID: scope.NodeID, ActorID: actor, RequestID: request.OperationID,
		RequestDigest: digestBytes(raw), CandidateDigest: digestBytes(raw), Mutation: domain.AuditClientRegistration, Result: domain.AuditCommitted,
		NodeID: scope.NodeID, SubjectID: subject.SubjectID, OccurredAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if len(authorization) != 0 {
		event.Authorization = authorization[0]
	}
	event.ID = domain.AuditOperationID(event)
	eventBody, err := json.Marshal(event)
	if err != nil || !event.Valid() {
		return nil, controller.ErrInvalidRequest
	}
	auditKey := auditResourcePrefix(s.root, scope.TenantID, scope.NodeID) + event.ID
	projectKey := auditProjectionKey(s.root, scope.TenantID, event.ID)
	for _, k := range []string{key, reservation, link, auditKey, projectKey} {
		conditions = append(conditions, clientv3.Compare(clientv3.Version(k), "=", 0))
	}
	result, err := s.txn(ctx).If(conditions...).Then(
		clientv3.OpPut(key, string(raw)), clientv3.OpPut(reservation, digestBytes(raw)), clientv3.OpPut(link, subject.SubjectID),
		clientv3.OpPut(auditKey, string(eventBody)), clientv3.OpPut(projectKey, string(eventBody)),
	).Commit()
	if err != nil {
		return nil, errors.Join(controller.ErrOutcomeUnknown, err)
	}
	if result.Succeeded {
		return &subject, nil
	}
	if prior, err := readPrior(); prior != nil || err != nil {
		return prior, err
	}
	return nil, domain.ErrInventorySequence
}
