package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type dnsRuleSourceHead struct {
	key        string
	scope      controller.AtomicCommit
	value      domain.DNSRuleSourceSnapshot
	conditions []clientv3.Cmp
}

func (s *Store) LookupDNSRuleSources(ctx context.Context, scope domain.DNSRuleSourceScope, fence domain.AuthFencePreconditions, generation *uint64) (domain.DNSRuleSourceSnapshot, error) {
	head, err := s.readDNSRuleSourceHead(ctx, scope, "dns-source-reader", fence)
	if err != nil {
		return domain.DNSRuleSourceSnapshot{}, err
	}
	if generation == nil || *generation == head.value.Generation {
		return head.value, nil
	}
	if *generation == 0 || *generation > head.value.Generation {
		return domain.DNSRuleSourceSnapshot{}, controller.ErrIntentNotFound
	}
	return s.readDNSRuleSourceHistory(ctx, head, *generation)
}

// StageDNSRuleSource fixes one normalized candidate per actor and library.
// The current snapshot and runtime deployment are unaffected by preview.
func (s *Store) StageDNSRuleSource(ctx context.Context, pending domain.DNSRuleSourcePending, fence domain.AuthFencePreconditions, now time.Time) (domain.DNSRuleSourceSnapshot, error) {
	var empty domain.DNSRuleSourceSnapshot
	if !compiler.ValidDNSRuleSourcePending(pending) || pending.AuthorizationFence != fence || !now.Before(pending.ExpiresAt) || pending.ExpiresAt.After(now.Add(compiler.DNSRuleSourcePreviewLifetime)) {
		return empty, compiler.ErrDNSRuleSourceInvalid
	}
	head, err := s.readDNSRuleSourceHead(ctx, pending.Scope, pending.Actor, fence)
	if err != nil {
		return empty, err
	}
	if head.value.Generation != pending.BaseGeneration {
		return empty, controller.ErrPlanConflict
	}
	active, err := s.pinOpenObjectLibrary(ctx, head.scope, keysFor(s.root, head.scope, 0, ""))
	if err != nil {
		return empty, err
	}
	head.conditions = append(head.conditions, active)
	if _, err := compiler.AdvanceDNSRuleSources(head.value, pending, now); err != nil {
		return empty, err
	}
	encoded, err := json.Marshal(pending)
	if err != nil || len(encoded) > compiler.DNSRuleSourceStorageLimit {
		return empty, compiler.ErrDNSRuleSourceInvalid
	}
	if _, err := s.dnsRuleSourceTxn(ctx, head, clientv3.OpPut(dnsRuleSourcePendingKey(head.key, pending.Actor), string(encoded))); err != nil {
		return empty, err
	}
	return head.value, nil
}

// SaveDNSRuleSource publishes and records the new immutable source snapshot
// with the same transaction. Exact saved tokens replay after a lost response.
func (s *Store) SaveDNSRuleSource(ctx context.Context, scope domain.DNSRuleSourceScope, actor string, fence domain.AuthFencePreconditions, expected uint64, token string, now time.Time) (domain.DNSRuleSourceSnapshot, error) {
	var empty domain.DNSRuleSourceSnapshot
	if !compiler.ValidDNSRuleSourceToken(token) || expected+1 == 0 {
		return empty, compiler.ErrDNSRuleSourceInvalid
	}
	head, err := s.readDNSRuleSourceHead(ctx, scope, actor, fence)
	if err != nil {
		return empty, err
	}
	if expected < head.value.Generation {
		old, err := s.readDNSRuleSourceHistory(ctx, head, expected+1)
		if err != nil {
			return empty, err
		}
		if old.PreviewToken != token || old.SavedBy != actor {
			return empty, controller.ErrPlanConflict
		}
		return old, nil
	}
	if expected != head.value.Generation {
		return empty, controller.ErrPlanConflict
	}
	active, err := s.pinOpenObjectLibrary(ctx, head.scope, keysFor(s.root, head.scope, 0, ""))
	if err != nil {
		return empty, err
	}
	head.conditions = append(head.conditions, active)
	pendingKey := dnsRuleSourcePendingKey(head.key, actor)
	reply, err := s.dnsRuleSourceTxn(ctx, head, clientv3.OpGet(pendingKey))
	if err != nil {
		return empty, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if rows[0] == nil {
		return empty, controller.ErrPlanConflict
	}
	var pending domain.DNSRuleSourcePending
	if !decodeDNSRuleSourceRow(rows[0], &pending) || !compiler.ValidDNSRuleSourcePending(pending) || pending.Scope != scope || pending.Actor != actor {
		return empty, controller.ErrOutcomeUnknown
	}
	if pending.Token != token || pending.BaseGeneration != expected || pending.AuthorizationFence != fence || !now.Before(pending.ExpiresAt) {
		return empty, controller.ErrPlanConflict
	}
	current, err := compiler.AdvanceDNSRuleSources(head.value, pending, now)
	if err != nil {
		return empty, err
	}
	raw, err := json.Marshal(current)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	versionKey := inputGenerationKey(head.key, current.Generation)
	head.conditions = append(head.conditions, recordCondition(pendingKey, rows[0]), recordCondition(versionKey, nil))
	_, err = s.dnsRuleSourceTxn(ctx, head, clientv3.OpPut(head.key, string(raw)), clientv3.OpPut(versionKey, string(raw)), clientv3.OpDelete(pendingKey))
	if err != nil {
		return empty, err
	}
	return current, nil
}

func dnsRuleSourcePendingKey(head, actor string) string { return head + "-pending/" + component(actor) }

func (s *Store) readDNSRuleSourceHead(ctx context.Context, scope domain.DNSRuleSourceScope, actor string, fence domain.AuthFencePreconditions) (dnsRuleSourceHead, error) {
	var head dnsRuleSourceHead
	if s == nil || s.writer == nil || ctx == nil || !compiler.ValidDNSRuleSourceScope(scope) || actor == "" {
		return head, controller.ErrInvalidRequest
	}
	if fence.TenantID != scope.TenantID || fence.FenceRevision == 0 || fence.EpochRevision == 0 || fence.AuthorityEpoch == "" {
		return head, controller.ErrAuthorizationChanged
	}
	head.scope = controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: scope.ResourceID(), ActorID: actor, AuthorizationFence: fence}
	keys := keysFor(s.root, head.scope, 0, "")
	head.key = keys.current + "-dns-rule-sources"
	head.conditions = s.authConditions(keys, fence)
	reply, err := s.dnsRuleSourceTxn(ctx, head, clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(head.key), firstInputGeneration(head.key))
	if err != nil {
		return dnsRuleSourceHead{}, err
	}
	rows, err := transactionReads(reply.Responses, 4)
	if err != nil || (rows[2] == nil) != (rows[3] == nil) {
		return dnsRuleSourceHead{}, controller.ErrOutcomeUnknown
	}
	if !validFence(rows[0], rows[1], head.scope) {
		return dnsRuleSourceHead{}, controller.ErrAuthorizationChanged
	}
	head.value.Scope = scope
	if rows[2] != nil && (!decodeDNSRuleSourceRow(rows[2], &head.value) || head.value.Scope != scope || !compiler.ValidDNSRuleSourceSnapshot(head.value)) {
		return dnsRuleSourceHead{}, controller.ErrOutcomeUnknown
	}
	pins, err := s.pinCompilationInputs(ctx, head.key, rows[2], head.value.Generation, head.conditions)
	if err != nil {
		return dnsRuleSourceHead{}, err
	}
	head.conditions = append(head.conditions, pins...)
	return head, nil
}

func (s *Store) readDNSRuleSourceHistory(ctx context.Context, head dnsRuleSourceHead, generation uint64) (domain.DNSRuleSourceSnapshot, error) {
	var result domain.DNSRuleSourceSnapshot
	reply, err := s.dnsRuleSourceTxn(ctx, head, clientv3.OpGet(inputGenerationKey(head.key, generation)))
	if err != nil {
		return result, err
	}
	rows, err := transactionReads(reply.Responses, 1)
	if err != nil || !decodeDNSRuleSourceRow(rows[0], &result) || !immutableKV(rows[0]) || result.Scope != head.value.Scope || result.Generation != generation || !compiler.ValidDNSRuleSourceSnapshot(result) {
		return domain.DNSRuleSourceSnapshot{}, controller.ErrOutcomeUnknown
	}
	return result, nil
}

func decodeDNSRuleSourceRow(row *mvccpb.KeyValue, output any) bool {
	if !durableAuthRecord(row, compiler.DNSRuleSourceStorageLimit) || json.Unmarshal(row.Value, output) != nil {
		return false
	}
	encoded, err := json.Marshal(output)
	return err == nil && bytes.Equal(encoded, row.Value)
}

func (s *Store) dnsRuleSourceTxn(ctx context.Context, head dnsRuleSourceHead, ops ...clientv3.Op) (*clientv3.TxnResponse, error) {
	keys := keysFor(s.root, head.scope, 0, "")
	reply, err := s.txn(ctx).If(head.conditions...).Then(ops...).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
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
	if !validFence(rows[0], rows[1], head.scope) {
		return nil, controller.ErrAuthorizationChanged
	}
	return nil, controller.ErrPlanConflict
}
