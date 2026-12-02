package etcd

import (
	"context"
	"encoding/base64"
	"math"
	"strings"
	"unicode/utf8"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/controller"
)

type workListVersion struct {
	revision uint64
	workID   string
	digest   string
	row      *mvccpb.KeyValue
}

func (s *Store) ListWork(ctx context.Context, request controller.AtomicWorkList) (controller.WorkPage, error) {
	page, _, err := s.readWorkHistory(ctx, request, 0)
	return page, err
}

// LookupIntentRevision uses the same version, Work and audit provenance as
// publication history, including versions written before immutable Work indexes.
func (s *Store) LookupIntentRevision(ctx context.Context, request controller.AtomicIntentRead, revision uint64) (controller.CurrentIntentRecord, bool, error) {
	var empty controller.CurrentIntentRecord
	if revision == 0 {
		return empty, false, controller.ErrInvalidRequest
	}
	_, row, err := s.readWorkHistory(ctx, controller.AtomicWorkList{
		TenantID: request.TenantID, ResourceID: request.ResourceID, AuthorizationFence: request.AuthorizationFence, PageSize: 1,
	}, revision)
	if err != nil || row == nil {
		return empty, false, err
	}
	var version versionRecord
	if decode(row.Value, &version) != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	return controller.CurrentIntentRecord{TenantID: version.TenantID, ResourceID: version.ResourceID,
		Revision: version.Revision, Digest: version.Digest, Content: version.Content}, true, nil
}

// An exact revision shares ListWork's verified history, including the first
// publication and current head. The returned row belongs to the requested
// revision and is only returned after all evidence passes the same fence.
func (s *Store) readWorkHistory(ctx context.Context, request controller.AtomicWorkList, exact uint64) (controller.WorkPage, *mvccpb.KeyValue, error) {
	if s == nil || s.writer == nil || s.client == nil || s.root == "" {
		return controller.WorkPage{}, nil, ErrIndependentEpochRequired
	}
	if ctx == nil || request.PageSize == 0 || request.PageSize > controller.MaxWorkPageSize {
		return controller.WorkPage{}, nil, controller.ErrInvalidRequest
	}
	for _, id := range []string{request.TenantID, request.ResourceID, request.AuthorizationFence.AuthorityEpoch} {
		if len(id) > controller.MaxCommitIDBytes || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
			return controller.WorkPage{}, nil, controller.ErrInvalidRequest
		}
	}
	fence := request.AuthorizationFence
	if fence.TenantID != request.TenantID || fence.FenceRevision == 0 || fence.EpochRevision == 0 ||
		fence.FenceRevision > math.MaxInt64 || fence.EpochRevision > math.MaxInt64 {
		return controller.WorkPage{}, nil, controller.ErrAuthorizationChanged
	}
	scope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: "work-list", AuthorizationFence: fence}
	keys := keysFor(s.root, scope, 0, "")
	head, err := s.readAuthorizedWorkRanges(ctx, scope, keys, nil, []clientv3.Op{clientv3.OpGet(keys.current), clientv3.OpGet(keys.identity)})
	if err != nil {
		return controller.WorkPage{}, nil, err
	}
	currentKV, identityKV := oneWorkListRow(head[0]), oneWorkListRow(head[1])
	if currentKV == nil && identityKV == nil {
		// Absence is a useful first-page result only after the authority read
		// also proves there is no orphaned history for this exact resource.
		state, err := s.readAuthorityScope(ctx, scope, keys, nil, false)
		if err != nil {
			return controller.WorkPage{}, nil, err
		}
		if state.current.Revision != 0 {
			return controller.WorkPage{}, nil, controller.ErrOutcomeUnknown
		}
		if request.BeforeRevision != 0 {
			return controller.WorkPage{}, nil, controller.ErrInvalidRequest
		}
		return controller.WorkPage{Items: []controller.WorkRecord{}}, nil, nil
	}
	if !durableAuthRecord(currentKV, 8<<10) || !durableAuthRecord(identityKV, 8<<10) || !immutableKV(identityKV) ||
		currentKV.CreateRevision != identityKV.CreateRevision {
		return controller.WorkPage{}, nil, controller.ErrOutcomeUnknown
	}
	current, err := readCurrent(currentKV)
	var owner identityRecord
	if err != nil || decode(identityKV.Value, &owner) != nil || owner.TenantID != scope.TenantID || owner.ResourceID != scope.ResourceID ||
		!validWorkID(owner.FirstWorkID) || (current.Revision == 1) != (owner.FirstWorkID == current.WorkID) {
		return controller.WorkPage{}, nil, controller.ErrOutcomeUnknown
	}
	top := current.Revision
	if exact != 0 {
		top = exact
		if exact > current.Revision {
			top = 0
		}
	} else if request.BeforeRevision != 0 {
		top = request.BeforeRevision - 1
		if top > current.Revision {
			return controller.WorkPage{}, nil, controller.ErrInvalidRequest
		}
	}
	count := min(top, uint64(request.PageSize))
	versions := make([]workListVersion, 0, count+2)
	seen := make(map[uint64]bool, count+2)
	for i := uint64(0); i < count; i++ {
		revision := top - i
		versions = append(versions, workListVersion{revision: revision})
		seen[revision] = true
	}
	for _, revision := range []uint64{1, current.Revision} {
		if !seen[revision] {
			versions = append(versions, workListVersion{revision: revision})
			seen[revision] = true
		}
	}
	conditions := []clientv3.Cmp{recordCondition(keys.current, currentKV), recordCondition(keys.identity, identityKV)}
	conditions, err = s.resolveWorkListVersions(ctx, scope, keys, conditions, versions, current, owner, currentKV, identityKV)
	if err != nil {
		return controller.WorkPage{}, nil, err
	}
	items, err := s.verifyWorkListPage(ctx, scope, keys, conditions, versions, int(count))
	if err != nil {
		return controller.WorkPage{}, nil, err
	}
	page := controller.WorkPage{LatestRevision: current.Revision, Items: items}
	if count < top {
		page.NextBeforeRevision = top - count + 1
	}
	if exact != 0 && top != 0 {
		return page, versions[0].row, nil
	}
	return page, nil, nil
}

func (s *Store) resolveWorkListVersions(ctx context.Context, scope controller.AtomicCommit, keys commitKeys,
	conditions []clientv3.Cmp, versions []workListVersion, current currentRecord, owner identityRecord,
	currentKV, identityKV *mvccpb.KeyValue,
) ([]clientv3.Cmp, error) {
	ops := make([]clientv3.Op, 0, 2*len(versions))
	for _, item := range versions {
		k := keysFor(s.root, scope, item.revision, "")
		ops = append(ops, clientv3.OpGet(k.version), clientv3.OpGet(k.workIndex))
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, conditions, ops)
	if err != nil {
		return nil, err
	}
	var legacy []int
	var lookups []clientv3.Op
	for i := range versions {
		item := &versions[i]
		item.row = oneWorkListRow(rows[2*i])
		var record versionRecord
		if !durableAuthRecord(item.row, 2*maxIntentBytes) || !immutableKV(item.row) ||
			decode(item.row.Value, &record) != nil || record.TenantID != scope.TenantID || record.ResourceID != scope.ResourceID ||
			record.Revision != item.revision || item.revision == 1 && item.row.CreateRevision != identityKV.CreateRevision ||
			item.revision == current.Revision && item.row.CreateRevision != currentKV.ModRevision {
			return nil, controller.ErrOutcomeUnknown
		}
		conditions = append(conditions, recordCondition(string(item.row.Key), item.row))
		if item.revision == current.Revision {
			item.digest = current.Digest
			item.workID = current.WorkID
		} else if item.revision == 1 {
			item.workID = owner.FirstWorkID
		}
		index := oneWorkListRow(rows[2*i+1])
		if index != nil {
			id := string(index.Value)
			if !durableAuthRecord(index, 256) || !immutableKV(index) || index.CreateRevision != item.row.CreateRevision ||
				!validWorkID(id) || item.workID != "" && item.workID != id {
				return nil, controller.ErrOutcomeUnknown
			}
			item.workID = id
		} else if rows[2*i+1].More || len(rows[2*i+1].Kvs) != 0 {
			return nil, controller.ErrOutcomeUnknown
		}
		conditions = append(conditions, recordCondition(keysFor(s.root, scope, item.revision, "").workIndex, index))
		if item.workID == "" {
			legacy = append(legacy, i)
			// Read key names at the immutable commit's modification revision,
			// even if historical MVCC snapshots have already been compacted.
			lookups = append(lookups, clientv3.OpGet(keys.work, clientv3.WithPrefix(), clientv3.WithKeysOnly(),
				clientv3.WithMinModRev(item.row.ModRevision), clientv3.WithMaxModRev(item.row.ModRevision), clientv3.WithLimit(3)))
		} else if !validWorkID(item.workID) {
			return nil, controller.ErrOutcomeUnknown
		}
	}
	if len(lookups) == 0 {
		return conditions, nil
	}
	matches, err := s.readAuthorizedWorkRanges(ctx, scope, keys, conditions, lookups)
	if err != nil {
		return nil, err
	}
	for i, versionIndex := range legacy {
		id, ok := legacyWorkListID(keys.work, matches[i], versions[versionIndex].row.ModRevision)
		if !ok {
			return nil, controller.ErrOutcomeUnknown
		}
		versions[versionIndex].workID = id
	}
	return conditions, nil
}

func legacyWorkListID(prefix string, result *etcdserverpb.RangeResponse, revision int64) (string, bool) {
	var workKey, release string
	if result == nil || result.More || len(result.Kvs) > 2 {
		return "", false
	}
	for _, row := range result.Kvs {
		if row == nil {
			return "", false
		}
		key, scoped := strings.CutPrefix(string(row.Key), prefix)
		if !scoped || !immutableKV(row) || row.Lease != 0 || row.ModRevision != revision {
			return "", false
		}
		if base, isRelease := strings.CutSuffix(key, "-release"); isRelease {
			release = base
		} else if workKey == "" {
			workKey = key
		} else {
			return "", false
		}
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(workKey)
	id := string(raw)
	return id, err == nil && validWorkID(id) && component(id) == workKey && (release == "" || release == workKey)
}

func (s *Store) verifyWorkListPage(ctx context.Context, scope controller.AtomicCommit, keys commitKeys,
	conditions []clientv3.Cmp, versions []workListVersion, count int,
) ([]controller.WorkRecord, error) {
	histories := make([]commitKeys, len(versions))
	workOps := make([]clientv3.Op, 0, len(versions))
	for i, item := range versions {
		histories[i] = keysFor(s.root, scope, item.revision, item.workID)
		workOps = append(workOps, clientv3.OpGet(histories[i].work))
	}
	works, err := s.readAuthorizedWorkRanges(ctx, scope, keys, conditions, workOps)
	if err != nil {
		return nil, err
	}
	// Scope every tenant-wide Work reference before reading its audit or
	// artifact. Keep those exact immutable records pinned in the final read.
	ops := make([]clientv3.Op, 0, 2*len(versions))
	result := make([]controller.WorkRecord, 0, count)
	for i, item := range versions {
		work := oneWorkListRow(works[i])
		var row workRecord
		if !durableAuthRecord(work, 64<<10) || !immutableKV(work) || work.CreateRevision != item.row.CreateRevision ||
			decode(work.Value, &row) != nil || row.TenantID != scope.TenantID || row.ResourceID != scope.ResourceID ||
			row.Revision != item.revision || row.WorkID != item.workID {
			return nil, controller.ErrOutcomeUnknown
		}
		history := histories[i]
		conditions = append(conditions, recordCondition(history.work, work))
		ops = append(ops, clientv3.OpGet(history.audit), clientv3.OpGet(releaseKey(history)))
		if i < count {
			result = append(result, controller.WorkRecord{TenantID: row.TenantID, ResourceID: row.ResourceID, WorkID: row.WorkID,
				Revision: row.Revision, PlanHash: row.PlanHash, ArtifactDigest: row.ArtifactDigest})
		}
	}
	rows, err := s.readAuthorizedWorkRanges(ctx, scope, keys, conditions, ops)
	if err != nil {
		return nil, err
	}
	var external bool
	for i, item := range versions {
		work, audit, release := oneWorkListRow(works[i]), oneWorkListRow(rows[2*i]), oneWorkListRow(rows[2*i+1])
		if !durableAuthRecord(audit, 64<<10) ||
			verifyHistory([]*mvccpb.KeyValue{item.row, work, audit, release}, scope.TenantID, scope.ResourceID,
				item.revision, item.workID, item.digest, "") != nil {
			return nil, controller.ErrOutcomeUnknown
		}
		fromObject, valid := s.verifyReleaseObject(ctx, release)
		if !valid {
			return nil, controller.ErrOutcomeUnknown
		}
		external = external || fromObject
		conditions = append(conditions, recordCondition(histories[i].audit, audit), recordCondition(releaseKey(histories[i]), release))
	}
	if external {
		if _, err := s.readAuthorizedWorkRanges(ctx, scope, keys, conditions, nil); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (s *Store) readAuthorizedWorkRanges(ctx context.Context, scope controller.AtomicCommit, keys commitKeys,
	conditions []clientv3.Cmp, reads []clientv3.Op,
) ([]*etcdserverpb.RangeResponse, error) {
	auth := []clientv3.Op{clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)}
	checks := append(s.authConditions(keys, scope.AuthorizationFence), conditions...)
	response, err := s.txn(ctx).If(checks...).Then(append(auth, reads...)...).Else(auth...).Commit()
	if canceled := ctx.Err(); canceled != nil {
		return nil, canceled
	}
	if err != nil || len(response.Responses) < 2 {
		return nil, controller.ErrOutcomeUnknown
	}
	fence, err := transactionReads(response.Responses[:2], 2)
	if err != nil || !validFence(fence[0], fence[1], scope) {
		return nil, controller.ErrAuthorizationChanged
	}
	if !response.Succeeded || len(response.Responses) != 2+len(reads) {
		return nil, controller.ErrOutcomeUnknown
	}
	result := make([]*etcdserverpb.RangeResponse, 0, len(reads))
	for _, entry := range response.Responses[2:] {
		row := entry.GetResponseRange()
		if row == nil {
			return nil, controller.ErrOutcomeUnknown
		}
		result = append(result, row)
	}
	return result, nil
}

func oneWorkListRow(result *etcdserverpb.RangeResponse) *mvccpb.KeyValue {
	if result == nil || result.More || len(result.Kvs) != 1 {
		return nil
	}
	return result.Kvs[0]
}
