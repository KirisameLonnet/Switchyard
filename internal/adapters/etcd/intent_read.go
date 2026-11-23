package etcd

import (
	"context"
	"math"
	"strings"
	"unicode/utf8"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/controller"
)

var _ controller.CurrentIntentStore = (*Store)(nil)

// LookupCurrentIntent performs a scoped read only on the isolated test store.
// Callers must first authenticate and authorize this exact tenant/resource;
// the supplied fence is not itself an authorization credential. All reads
// atomically compare that fence and the epoch mirror. The production store
// remains disabled: a mirror is not an independent rollback-safe authority.
// Missing, malformed or inconsistent state is unknown, never a 404. A valid
// result proves only the checked records within this authority snapshot, not
// historical completeness, release validity, reachability or installation.
func (s *Store) LookupCurrentIntent(ctx context.Context, request controller.AtomicIntentRead) (controller.CurrentIntentRecord, bool, error) {
	empty := controller.CurrentIntentRecord{}
	if s == nil || !s.sandbox || s.client == nil || s.root == "" {
		return empty, false, ErrIndependentEpochRequired
	}
	if ctx == nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if err := ctx.Err(); err != nil {
		return empty, false, err
	}
	for _, v := range []string{request.TenantID, request.ResourceID, request.AuthorizationFence.AuthorityEpoch} {
		if len(v) == 0 || len(v) > controller.MaxCommitIDBytes || !utf8.ValidString(v) || strings.TrimSpace(v) == "" {
			return empty, false, controller.ErrInvalidRequest
		}
	}
	f := request.AuthorizationFence
	if f.TenantID != request.TenantID || f.FenceRevision == 0 || f.EpochRevision == 0 || f.FenceRevision > math.MaxInt64 || f.EpochRevision > math.MaxInt64 {
		return empty, false, controller.ErrAuthorizationChanged
	}
	// This validates the stored fence's structure and active phase only; it
	// does not authenticate the actor or authorize the resource.
	scope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: "isolated-intent-read", AuthorizationFence: f}
	keys := keysFor(s.root, scope, 0, "unused")
	first, err := s.client.Txn(ctx).If(authConditions(keys, f)...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(keys.current), clientv3.OpGet(keys.identity)).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if err = ctx.Err(); err != nil {
		return empty, false, err
	}
	if !first.Succeeded {
		return empty, false, controller.ErrAuthorizationChanged
	}
	reads, err := transactionReads(first.Responses, 4)
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if !validFence(reads[0], reads[1], scope) {
		return empty, false, controller.ErrAuthorizationChanged
	}
	currentKV, identityKV := reads[2], reads[3]
	if currentKV == nil || !immutableKV(identityKV) || currentKV.CreateRevision <= 0 || currentKV.ModRevision < currentKV.CreateRevision || currentKV.CreateRevision != identityKV.CreateRevision {
		return empty, false, controller.ErrOutcomeUnknown
	}
	// Size limits are checked after gRPC receipt, not a transport allocation bound.
	if len(currentKV.Value) > 64<<10 || len(identityKV.Value) > 64<<10 {
		return empty, false, controller.ErrOutcomeUnknown
	}
	current, err := readCurrent(currentKV)
	if err != nil || current.Revision == 0 {
		return empty, false, controller.ErrOutcomeUnknown
	}
	var identity identityRecord
	if decode(identityKV.Value, &identity) != nil || identity.TenantID != request.TenantID || identity.ResourceID != request.ResourceID || !validWorkID(identity.FirstWorkID) {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if current.Revision == 1 && identity.FirstWorkID != current.WorkID {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if current.Revision != 1 && identity.FirstWorkID == current.WorkID {
		return empty, false, controller.ErrOutcomeUnknown
	}
	currentKeys := keysFor(s.root, scope, current.Revision, current.WorkID)
	workKeys := []string{currentKeys.work}
	workIDs := []string{current.WorkID}
	workRevisions := []uint64{current.Revision}
	if current.Revision != 1 {
		firstKeys := keysFor(s.root, scope, 1, identity.FirstWorkID)
		workKeys = append(workKeys, firstKeys.work)
		workIDs = append(workIDs, identity.FirstWorkID)
		workRevisions = append(workRevisions, 1)
	}
	conditions := append(authConditions(keys, f),
		clientv3.Compare(clientv3.CreateRevision(keys.current), "=", currentKV.CreateRevision), clientv3.Compare(clientv3.ModRevision(keys.current), "=", currentKV.ModRevision), clientv3.Compare(clientv3.Value(keys.current), "=", string(currentKV.Value)),
		clientv3.Compare(clientv3.CreateRevision(keys.identity), "=", identityKV.CreateRevision), clientv3.Compare(clientv3.ModRevision(keys.identity), "=", identityKV.ModRevision), clientv3.Compare(clientv3.Value(keys.identity), "=", string(identityKV.Value)))
	workOps := []clientv3.Op{clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)}
	for _, key := range workKeys {
		workOps = append(workOps, clientv3.OpGet(key))
	}
	second, err := s.client.Txn(ctx).If(conditions...).Then(workOps...).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if err = ctx.Err(); err != nil {
		return empty, false, err
	}
	if !second.Succeeded {
		state, e := transactionReads(second.Responses, 2)
		if e != nil {
			return empty, false, controller.ErrOutcomeUnknown
		}
		if !validFence(state[0], state[1], scope) {
			return empty, false, controller.ErrAuthorizationChanged
		}
		return empty, false, controller.ErrOutcomeUnknown
	}
	workReads, err := transactionReads(second.Responses, len(workOps))
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if !validFence(workReads[0], workReads[1], scope) {
		return empty, false, controller.ErrAuthorizationChanged
	}
	works := workReads[2:]
	for i, record := range works {
		if !immutableKV(record) || len(record.Value) > 64<<10 {
			return empty, false, controller.ErrOutcomeUnknown
		}
		var work workRecord
		if decode(record.Value, &work) != nil || work.TenantID != request.TenantID || work.ResourceID != request.ResourceID || work.Revision != workRevisions[i] || work.WorkID != workIDs[i] {
			return empty, false, controller.ErrOutcomeUnknown
		}
	}
	if currentKV.ModRevision != works[0].CreateRevision || identityKV.CreateRevision != works[len(works)-1].CreateRevision {
		return empty, false, controller.ErrOutcomeUnknown
	}
	// Only after each tenant-global work reference is scoped and verified may
	// its audit be read. Pin both pointers and all work records in the final
	// fence-protected, linearizable transaction.
	for i, key := range workKeys {
		record := works[i]
		conditions = append(conditions, clientv3.Compare(clientv3.CreateRevision(key), "=", record.CreateRevision), clientv3.Compare(clientv3.ModRevision(key), "=", record.ModRevision), clientv3.Compare(clientv3.Value(key), "=", string(record.Value)))
	}
	historyOps := []clientv3.Op{clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(currentKeys.version), clientv3.OpGet(currentKeys.audit)}
	if current.Revision != 1 {
		firstKeys := keysFor(s.root, scope, 1, identity.FirstWorkID)
		historyOps = append(historyOps, clientv3.OpGet(firstKeys.version), clientv3.OpGet(firstKeys.audit))
	}
	third, err := s.client.Txn(ctx).If(conditions...).Then(historyOps...).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if err = ctx.Err(); err != nil {
		return empty, false, err
	}
	if !third.Succeeded {
		state, e := transactionReads(third.Responses, 2)
		if e != nil {
			return empty, false, controller.ErrOutcomeUnknown
		}
		if !validFence(state[0], state[1], scope) {
			return empty, false, controller.ErrAuthorizationChanged
		}
		return empty, false, controller.ErrOutcomeUnknown
	}
	records, err := transactionReads(third.Responses, len(historyOps))
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if !validFence(records[0], records[1], scope) {
		return empty, false, controller.ErrAuthorizationChanged
	}
	for i := 2; i < len(records); i++ {
		if records[i] == nil {
			return empty, false, controller.ErrOutcomeUnknown
		}
		limit := 64 << 10
		if (i-2)%2 == 0 {
			limit = 2 * maxIntentBytes
		}
		if len(records[i].Value) > limit {
			return empty, false, controller.ErrOutcomeUnknown
		}
	}
	if verifyHistory([]*mvccpb.KeyValue{records[2], works[0], records[3]}, request.TenantID, request.ResourceID, current.Revision, current.WorkID, current.Digest, "") != nil || currentKV.ModRevision != records[2].CreateRevision {
		return empty, false, controller.ErrOutcomeUnknown
	}
	firstVersion := records[2]
	if current.Revision != 1 {
		firstVersion = records[4]
		if verifyHistory([]*mvccpb.KeyValue{records[4], works[1], records[5]}, request.TenantID, request.ResourceID, 1, identity.FirstWorkID, "", "") != nil {
			return empty, false, controller.ErrOutcomeUnknown
		}
	}
	if identityKV.CreateRevision != firstVersion.CreateRevision {
		return empty, false, controller.ErrOutcomeUnknown
	}
	var version versionRecord
	if decode(records[2].Value, &version) != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if err = ctx.Err(); err != nil {
		return empty, false, err
	}
	return controller.CurrentIntentRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, Revision: current.Revision, Digest: current.Digest, Content: append([]byte(nil), version.Content...)}, true, nil
}
