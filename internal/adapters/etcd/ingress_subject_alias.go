package etcd

import (
	"context"
	"encoding/json"
	"math"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const ingressSubjectAliasVersion = "switchyard.ingress-subject-alias.v1"

type ingressSubjectAlias struct {
	SchemaVersion      string `json:"schemaVersion"`
	RegistrationDigest string `json:"registrationSha256"`
	TenantID           string `json:"tenantId"`
	NodeID             string `json:"nodeId"`
	SubjectID          string `json:"subjectId"`
	ActorID            string `json:"actorId"`
	OperationID        string `json:"operationId"`
	Revision           uint64 `json:"revision"`
	Alias              string `json:"alias"`
}

func ingressSubjectAliasPrefix(root, tenant string) string {
	return root + "/tenants/" + component(tenant) + "/inventory/subject-aliases/"
}

func decodeIngressSubjectAlias(row *mvccpb.KeyValue, registered *mvccpb.KeyValue, subject *IngressSubjectRegistration) (ingressSubjectAlias, error) {
	var alias ingressSubjectAlias
	if !durableAuthRecord(row, MaxIngressSubjectRecord) || row.ModRevision <= registered.ModRevision ||
		decode(row.Value, &alias) != nil || alias.SchemaVersion != ingressSubjectAliasVersion ||
		alias.RegistrationDigest != digestBytes(registered.Value) || alias.Revision == 0 ||
		alias.TenantID != subject.TenantID || alias.NodeID != subject.NodeID || alias.SubjectID != subject.SubjectID || !sandboxNodeID(alias.ActorID) {
		return ingressSubjectAlias{}, controller.ErrOutcomeUnknown
	}
	request := domain.UpdateIngressSubjectAlias{TenantID: alias.TenantID, NodeID: alias.NodeID, SubjectID: alias.SubjectID,
		Alias: alias.Alias, OperationID: alias.OperationID, ExpectedRevision: alias.Revision - 1}
	if !request.Valid() {
		return ingressSubjectAlias{}, controller.ErrOutcomeUnknown
	}
	return alias, nil
}

func decodeCurrentIngressSubject(registration, reservation, current *mvccpb.KeyValue, tenant, subject string) (*IngressSubjectRegistration, error) {
	out, err := decodeIngressSubject(registration, reservation, tenant, subject)
	if err != nil || current == nil {
		return out, err
	}
	alias, err := decodeIngressSubjectAlias(current, registration, out)
	if err != nil || current.Version <= 0 || alias.Revision != uint64(current.Version) {
		return nil, controller.ErrOutcomeUnknown
	}
	out.Alias, out.AliasRevision = &alias.Alias, alias.Revision
	return out, nil
}

// UpdateIngressSubjectAlias compares the original registration, the live
// alias revision and an actor-scoped operation receipt in the authorized
// transaction. Registration and discovery association bytes are untouched.
func (s *Store) UpdateIngressSubjectAlias(ctx context.Context, request domain.UpdateIngressSubjectAlias, actor string, fence domain.AuthFencePreconditions) (*IngressSubjectRegistration, error) {
	if s == nil || s.writer == nil || ctx == nil || !request.Valid() || !sandboxNodeID(actor) {
		return nil, controller.ErrInvalidRequest
	}
	if fence.TenantID != request.TenantID || fence.AuthorityEpoch != s.writer.head.Epoch || fence.FenceRevision == 0 ||
		fence.EpochRevision == 0 || fence.FenceRevision > math.MaxInt64 || fence.EpochRevision > math.MaxInt64 {
		return nil, controller.ErrAuthorizationUnknown
	}
	scope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.NodeID, ActorID: actor, AuthorizationFence: fence}
	keys := keysFor(s.root, scope, 0, "")
	registration, reservation := ingressSubjectKeys(s.root, request.TenantID, request.SubjectID)
	current := ingressSubjectAliasPrefix(s.root, request.TenantID) + component(request.SubjectID)
	operation := s.root + "/tenants/" + component(request.TenantID) + "/inventory/subject-alias-operations/" +
		component(request.SubjectID) + "/" + component(actor) + "/" + component(request.OperationID)
	reads := []clientv3.Op{clientv3.OpGet(registration), clientv3.OpGet(reservation), clientv3.OpGet(current), clientv3.OpGet(operation)}
	for range 2 {
		rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, reads)
		if err != nil {
			return nil, err
		}
		r, reserved, oldAlias, prior := oneWorkListRow(rows[0]), oneWorkListRow(rows[1]), oneWorkListRow(rows[2]), oneWorkListRow(rows[3])
		if r == nil && reserved == nil && oldAlias == nil && prior == nil {
			return nil, nil
		}
		subject, err := decodeCurrentIngressSubject(r, reserved, oldAlias, request.TenantID, request.SubjectID)
		if err != nil {
			return nil, err
		}
		if subject.NodeID != request.NodeID {
			return nil, nil
		}
		if prior != nil {
			alias, err := decodeIngressSubjectAlias(prior, r, subject)
			if err != nil || !immutableKV(prior) || oldAlias == nil || prior.ModRevision > oldAlias.ModRevision ||
				alias.Revision > subject.AliasRevision || alias.ActorID != actor || alias.OperationID != request.OperationID {
				return nil, controller.ErrOutcomeUnknown
			}
			if alias.Revision != request.ExpectedRevision+1 || alias.Alias != request.Alias {
				return nil, controller.ErrIdempotencyConflict
			}
			subject.Alias, subject.AliasRevision = &alias.Alias, alias.Revision
			return subject, nil
		}
		if subject.AliasRevision != request.ExpectedRevision {
			return nil, controller.ErrRevisionConflict
		}
		alias := ingressSubjectAlias{SchemaVersion: ingressSubjectAliasVersion, RegistrationDigest: digestBytes(r.Value), TenantID: subject.TenantID,
			NodeID: subject.NodeID, SubjectID: subject.SubjectID, ActorID: actor, OperationID: request.OperationID,
			Revision: subject.AliasRevision + 1, Alias: request.Alias}
		value, _ := json.Marshal(alias)
		checks := append(s.authConditions(keys, fence), recordCondition(registration, r), recordCondition(reservation, reserved),
			recordCondition(current, oldAlias), recordCondition(operation, nil))
		updated, err := s.txn(ctx).If(checks...).Then(clientv3.OpPut(current, string(value)), clientv3.OpPut(operation, string(value))).Commit()
		if err != nil || updated == nil {
			return nil, controller.ErrOutcomeUnknown
		}
		if updated.Succeeded {
			subject.Alias, subject.AliasRevision = &alias.Alias, alias.Revision
			return subject, nil
		}
	}
	return nil, controller.ErrOutcomeUnknown
}
