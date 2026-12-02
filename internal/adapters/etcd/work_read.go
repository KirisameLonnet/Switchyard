package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"strings"
	"unicode/utf8"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var _ controller.WorkReadStore = (*Store)(nil)

// LookupWork reads an already-authorized resource's work from the assembled
// store. The authorization decision must be made independently for the exact
// tenant/resource before this method is called. This method only checks the
// supplied active fence in the same linearizable transactions as each read;
// it does not authenticate the caller or provide a recovery-safe independent
// epoch; the assembly's recovery protocol supplies that epoch.
//
// Missing work, a different resource, or malformed/inconsistent work, audit
// and version evidence all return unknown. The tenant-wide work key alone
// cannot prove a resource-scoped absence or distinguish deletion/recovery from
// a never-existing work item. This store therefore does not return not-found.
func (s *Store) LookupWork(ctx context.Context, request controller.AtomicWorkRead) (controller.WorkRecord, bool, error) {
	empty := controller.WorkRecord{}
	if s == nil || s.client == nil || s.root == "" {
		return empty, false, ErrIndependentEpochRequired
	}
	if ctx == nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if ctx.Err() != nil {
		return empty, false, ctx.Err()
	}
	for _, v := range []string{request.TenantID, request.ResourceID, request.WorkID, request.AuthorizationFence.AuthorityEpoch} {
		if len(v) == 0 || len(v) > 1024 || !utf8.ValidString(v) || strings.TrimSpace(v) == "" {
			return empty, false, controller.ErrInvalidRequest
		}
	}
	if !validWorkID(request.WorkID) {
		return empty, false, controller.ErrInvalidRequest
	}
	if request.Traffic != nil && request.ReadArtifact {
		return empty, false, controller.ErrInvalidRequest
	}
	f := request.AuthorizationFence
	if f.TenantID != request.TenantID || f.FenceRevision == 0 || f.EpochRevision == 0 || f.FenceRevision > math.MaxInt64 || f.EpochRevision > math.MaxInt64 {
		return empty, false, controller.ErrAuthorizationChanged
	}
	// validFence uses a synthetic decision only for structural validation of
	// the persisted active fence; the caller has already authorized the read.
	scope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: "isolated-work-read", AuthorizationFence: f}
	keys := keysFor(s.root, scope, 0, request.WorkID)
	first, err := s.txn(ctx).If(s.authConditions(keys, f)...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(keys.work)).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if ctx.Err() != nil {
		return empty, false, ctx.Err()
	}
	if !first.Succeeded {
		return empty, false, controller.ErrAuthorizationChanged
	}
	reads, err := transactionReads(first.Responses, 3)
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if !validFence(reads[0], reads[1], scope) {
		return empty, false, controller.ErrAuthorizationChanged
	}
	workKV := reads[2]
	if !immutableKV(workKV) {
		return empty, false, controller.ErrOutcomeUnknown
	}
	// These checks bound decoding after receipt; the sandbox client transport
	// must separately bound gRPC receive allocation if that is required.
	if len(workKV.Value) > 64<<10 {
		return empty, false, controller.ErrOutcomeUnknown
	}
	var work workRecord
	if decode(workKV.Value, &work) != nil || work.TenantID != request.TenantID || work.WorkID != request.WorkID || work.Revision == 0 || strings.TrimSpace(work.ResourceID) == "" || len(work.ResourceID) > 1024 || !utf8.ValidString(work.ResourceID) {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if work.ResourceID != request.ResourceID {
		return empty, false, controller.ErrOutcomeUnknown
	}
	actual := scope
	actual.ResourceID = work.ResourceID
	history := keysFor(s.root, actual, work.Revision, request.WorkID)
	conditions := append(s.authConditions(keys, f),
		clientv3.Compare(clientv3.CreateRevision(keys.work), "=", workKV.CreateRevision), clientv3.Compare(clientv3.ModRevision(keys.work), "=", workKV.ModRevision), clientv3.Compare(clientv3.Value(keys.work), "=", string(workKV.Value)))
	second, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch), clientv3.OpGet(history.version),
		clientv3.OpGet(keys.work), clientv3.OpGet(keys.audit), clientv3.OpGet(releaseKey(keys))).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if ctx.Err() != nil {
		return empty, false, ctx.Err()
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
	records, err := transactionReads(second.Responses, 6)
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if !validFence(records[0], records[1], scope) {
		return empty, false, controller.ErrAuthorizationChanged
	}
	if records[2] == nil || len(records[2].Value) > 2*maxIntentBytes || records[4] == nil || len(records[4].Value) > 64<<10 {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if verifyHistory(records[2:6], request.TenantID, work.ResourceID, work.Revision, request.WorkID, "", "") != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	result := controller.WorkRecord{TenantID: work.TenantID, ResourceID: work.ResourceID, WorkID: work.WorkID, Revision: work.Revision,
		PlanHash: work.PlanHash, ArtifactDigest: work.ArtifactDigest}
	var raw []byte
	if (domain.IsObjectLibraryResourceID(work.ResourceID) || domain.IsEgressTargetResourceID(work.ResourceID)) && work.PlanHash == "" {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if work.PlanHash != "" {
		publication, ok := readPublication(records[5], work.TenantID, work.ResourceID, work.WorkID, work.Revision, work.PlanHash, work.ArtifactDigest)
		if !ok {
			return empty, false, controller.ErrOutcomeUnknown
		}
		raw, ok = s.releaseBytes(ctx, publication)
		if !ok {
			return empty, false, controller.ErrOutcomeUnknown
		}
		if publication.hasObject() {
			conditions = append(conditions, recordCondition(history.version, records[2]),
				recordCondition(keys.audit, records[4]), recordCondition(releaseKey(keys), records[5]))
			if _, err := s.readAuthorizedWorkRanges(ctx, scope, keys, conditions, nil); err != nil {
				return empty, false, err
			}
		}
		if domain.IsObjectLibraryResourceID(work.ResourceID) {
			plan, err := compiler.VerifyObjectLibraryRelease(raw, work.TenantID, work.ResourceID, work.PlanHash)
			var version versionRecord
			if err != nil || decode(records[2].Value, &version) != nil || plan.Revision != work.Revision || !bytes.Equal(plan.CandidateJSON, version.Content) || plan.Source == nil || plan.Source.Version != compiler.ObjectLibrarySourcesSnapshotVersion(work.ResourceID, publication.InputGeneration) {
				return empty, false, controller.ErrOutcomeUnknown
			}
		}
		if domain.IsEgressTargetResourceID(work.ResourceID) {
			plan, err := compiler.VerifyEgressTargetRelease(raw, work.TenantID, work.ResourceID, work.PlanHash)
			var version versionRecord
			if err != nil || decode(records[2].Value, &version) != nil || plan.Revision != work.Revision || !bytes.Equal(plan.CandidateJSON, version.Content) || plan.Resolved.Intent.Input.Generation != publication.InputGeneration {
				return empty, false, controller.ErrOutcomeUnknown
			}
		}
	}
	if request.ReadArtifact {
		if raw != nil {
			result.Artifact = &controller.WorkArtifact{Content: raw}
		}
	} else {
		var format struct {
			SchemaVersion string `json:"schemaVersion"`
		}
		if json.Unmarshal(raw, &format) == nil && format.SchemaVersion == compiler.RoleBindingReleaseSchema {
			result.RoleBindingInstallation, err = s.lookupRoleBindingWork(ctx, request, history, scope, work, records[5], raw)
		} else {
			result.Installation, err = s.lookupRoutedWork(ctx, request, history, scope, work, records[5], raw)
		}
	}
	if err != nil {
		return empty, false, err
	}
	if request.Traffic != nil {
		traffic, err := compiler.InspectPublishedTraffic(raw, work.TenantID, work.ResourceID, work.PlanHash, *request.Traffic)
		if err != nil {
			return empty, false, controller.ErrOutcomeUnknown
		}
		result.Traffic = &traffic
	}
	if ctx.Err() != nil {
		return empty, false, ctx.Err()
	}
	return result, true, nil
}
