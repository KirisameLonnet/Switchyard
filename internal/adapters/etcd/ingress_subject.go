package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

const (
	ingressSubjectVersion   = "switchyard.ingress-subject.v1"
	MaxIngressSubjectRecord = 32 << 10
)

var ErrIngressSubjectConflict = errors.New("ingress subject ID has already been reserved")

// IngressSubjectRegistration declares a stable ID at an explicitly selected
// ingress point. It does not infer device identity or grant management rights.
type IngressSubjectRegistration struct {
	TenantID       string  `json:"tenantId"`
	NodeID         string  `json:"nodeId"`
	IngressPointID string  `json:"ingressPointId"`
	SubjectID      string  `json:"subjectId"`
	Alias          *string `json:"alias,omitempty"`
}

type ingressSubjectRecord struct {
	Version string                     `json:"schemaVersion"`
	Subject IngressSubjectRegistration `json:"subject"`
}

func validIngressSubject(subject IngressSubjectRegistration) bool {
	if !sandboxNodeID(subject.TenantID) || !sandboxNodeID(subject.NodeID) ||
		!sandboxNodeID(subject.IngressPointID) || !sandboxNodeID(subject.SubjectID) {
		return false
	}
	return subject.Alias == nil || (len(*subject.Alias) <= 1024 && utf8.ValidString(*subject.Alias) && strings.IndexFunc(*subject.Alias, unicode.IsControl) < 0)
}

func ingressSubjectKeys(root, tenant, subject string) (record, reservation string) {
	key := root + "/tenants/" + component(tenant) + "/inventory/ingress-subjects/" + component(subject)
	return key + "/registration", key + "/reservation"
}

// RegisterIngressSubject is an independently fenced, create-only operator
// registration. The durable reservation prevents a missing registration from
// making its ID reusable. Only an exact retry has a successful replay.
func (s *Store) RegisterIngressSubject(ctx context.Context, raw []byte) error {
	var subject IngressSubjectRegistration
	if s == nil || s.writer == nil || ctx == nil || len(raw) == 0 || len(raw) > MaxIngressSubjectRecord ||
		decode(raw, &subject) != nil || !validIngressSubject(subject) {
		return controller.ErrInvalidRequest
	}
	value, err := json.Marshal(ingressSubjectRecord{Version: ingressSubjectVersion, Subject: subject})
	if err != nil || len(value) > MaxIngressSubjectRecord {
		return controller.ErrInvalidRequest
	}
	key, reservation := ingressSubjectKeys(s.root, subject.TenantID, subject.SubjectID)
	reply, err := s.txn(ctx).If(
		clientv3.Compare(clientv3.Version(key), "=", 0), clientv3.Compare(clientv3.Version(reservation), "=", 0),
	).Then(clientv3.OpPut(key, string(value)), clientv3.OpPut(reservation, digestBytes(value))).
		Else(clientv3.OpGet(key), clientv3.OpGet(reservation)).Commit()
	if err != nil {
		return controller.ErrOutcomeUnknown
	}
	if reply.Succeeded {
		return nil
	}
	rows, err := transactionReads(reply.Responses, 2)
	if err != nil || rows[0] == nil && rows[1] == nil {
		return controller.ErrOutcomeUnknown
	}
	if rows[0] == nil && immutableKV(rows[1]) && rows[1].Lease == 0 && validDigest(string(rows[1].Value)) {
		return ErrIngressSubjectConflict
	}
	if _, err := decodeIngressSubject(rows[0], rows[1], subject.TenantID, subject.SubjectID); err != nil {
		return err
	}
	if !bytes.Equal(rows[0].Value, value) {
		return ErrIngressSubjectConflict
	}
	return nil
}

// LookupIngressSubject checks the already-authorized exact scope and reads its
// registration and reservation in the same active authorization transaction.
func (s *Store) LookupIngressSubject(ctx context.Context, tenant, subject, actor string, fence domain.AuthFencePreconditions) (*IngressSubjectRegistration, error) {
	if s == nil || s.writer == nil || ctx == nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if !sandboxNodeID(tenant) || !sandboxNodeID(subject) || !sandboxNodeID(actor) {
		return nil, controller.ErrInvalidRequest
	}
	if fence.TenantID != tenant || fence.AuthorityEpoch != s.writer.head.Epoch ||
		fence.FenceRevision == 0 || fence.FenceRevision > math.MaxInt64 || fence.EpochRevision == 0 || fence.EpochRevision > math.MaxInt64 {
		return nil, controller.ErrAuthorizationUnknown
	}
	scope := controller.AtomicCommit{TenantID: tenant, ResourceID: subject, ActorID: actor, AuthorizationFence: fence}
	keys := keysFor(s.root, scope, 0, "")
	key, reservation := ingressSubjectKeys(s.root, tenant, subject)
	reply, err := s.txn(ctx).If(s.authConditions(keys, fence)...).Then(
		clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(key), clientv3.OpGet(reservation),
	).Commit()
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if !reply.Succeeded {
		return nil, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(reply.Responses, 4)
	if err != nil {
		return nil, controller.ErrOutcomeUnknown
	}
	if !validFence(rows[0], rows[1], scope) {
		return nil, controller.ErrAuthorizationUnknown
	}
	if rows[2] == nil && rows[3] == nil {
		return nil, nil
	}
	return decodeIngressSubject(rows[2], rows[3], tenant, subject)
}

func decodeIngressSubject(record, reservation *mvccpb.KeyValue, tenant, subject string) (*IngressSubjectRegistration, error) {
	var value ingressSubjectRecord
	if !durableAuthRecord(record, MaxIngressSubjectRecord) || !immutableKV(record) ||
		!durableAuthRecord(reservation, 64) || !immutableKV(reservation) ||
		record.ModRevision != reservation.ModRevision || string(reservation.Value) != digestBytes(record.Value) ||
		decode(record.Value, &value) != nil || value.Version != ingressSubjectVersion ||
		value.Subject.TenantID != tenant || value.Subject.SubjectID != subject || !validIngressSubject(value.Subject) {
		return nil, controller.ErrOutcomeUnknown
	}
	return &value.Subject, nil
}
