package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/compileworker"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type preparedObjectLibraryCompilation struct {
	artifact   []byte
	hash       string
	generation uint64
	conditions []clientv3.Cmp
}

func (s *Store) compileObjectLibrary(ctx context.Context, request controller.AtomicCommit) (preparedObjectLibraryCompilation, error) {
	var empty preparedObjectLibraryCompilation
	if s == nil || s.writer == nil || ctx == nil || request.ExpectedRevision == math.MaxUint64 {
		return empty, controller.ErrInvalidRequest
	}
	library, err := compiler.ParseObjectLibraryIntent(request.TenantID, request.Content)
	if err != nil || request.ResourceID != domain.ObjectLibraryResourceID(library.TenantID, library.LibraryID) {
		return empty, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, request, 0, "")
	state, err := s.readAuthorityScope(ctx, request, keys, nil, false)
	if err != nil {
		return empty, err
	}
	if state.current.Revision != request.ExpectedRevision {
		return empty, controller.ErrRevisionConflict
	}
	conditions := scopeConditions(keys, state)
	active, err := s.pinOpenObjectLibrary(ctx, request, keys)
	if err != nil {
		return empty, err
	}
	conditions = append(conditions, active)
	var baseline *compiler.ObjectLibraryBaseline
	var before domain.ObjectLibraryIntent
	if state.current.Revision != 0 {
		version, current, err := s.objectLibraryCurrentVersion(ctx, request.TenantID, request.ResourceID, state)
		if err != nil {
			return empty, err
		}
		baseline = &compiler.ObjectLibraryBaseline{Revision: version.Revision, Digest: version.Digest, Content: bytes.Clone(version.Content)}
		before = current.Resolved.Library
	}
	if err := s.validateObjectLibraryMembers(ctx, request, library, before); err != nil {
		return empty, err
	}
	source, generation, sourcePins, err := s.readObjectLibrarySources(ctx, request, library.LibraryID)
	if err != nil {
		return empty, err
	}
	conditions = append(conditions, sourcePins...)
	artifact, hash, err := s.compile(ctx, compileworker.Request{Kind: compileworker.ObjectLibrary, OperationID: request.RequestID,
		TenantID: request.TenantID, ResourceID: request.ResourceID, Revision: request.ExpectedRevision + 1,
		Candidate: request.Content, ObjectBaseline: baseline, ObjectSource: &source})
	if err != nil {
		return empty, err
	}
	if len(artifact) > maxReleaseArtifact && s.releaseObjects == nil {
		return empty, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unsupported-capability", Field: "storage.releaseObjects", Details: "large object library configuration storage is unavailable"})
	}
	return preparedObjectLibraryCompilation{artifact: artifact, hash: hash, generation: generation, conditions: conditions}, nil
}

func (s *Store) objectLibraryCurrentVersion(ctx context.Context, tenant, resource string, state authoritySnapshot) (versionRecord, compiler.ObjectLibraryCompilation, error) {
	var version versionRecord
	var release releaseRecord
	var empty compiler.ObjectLibraryCompilation
	if !state.currentPublished || state.current.Revision == 0 {
		return version, empty, controller.ErrOutcomeUnknown
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: tenant, ResourceID: resource}, state.current.Revision, state.current.WorkID)
	for _, record := range state.references {
		if record.key == keys.version && decode(record.kv.Value, &version) != nil {
			return versionRecord{}, empty, controller.ErrOutcomeUnknown
		}
		if record.key == releaseKey(keys) && decode(record.kv.Value, &release) != nil {
			return versionRecord{}, empty, controller.ErrOutcomeUnknown
		}
	}
	raw, valid := s.releaseBytes(ctx, release)
	if !valid {
		return versionRecord{}, empty, controller.ErrOutcomeUnknown
	}
	plan, err := compiler.VerifyObjectLibraryRelease(raw, tenant, resource, release.PlanHash)
	if err != nil || version.Revision != state.current.Revision || plan.Revision != version.Revision || !bytes.Equal(plan.CandidateJSON, version.Content) || plan.Source == nil || plan.Source.Version != compiler.ObjectLibrarySourcesSnapshotVersion(resource, release.InputGeneration) {
		return versionRecord{}, empty, controller.ErrOutcomeUnknown
	}
	return version, plan, nil
}

// readInternalAuthorityScope reads the current revision and its immutable
// history under the control writer, without a per-actor fence. Internal
// coordinators use it to discover what to advance; every write still goes
// through the ordinary actor-authorized commit path.
func (s *Store) readInternalAuthorityScope(ctx context.Context, request controller.AtomicCommit, keys commitKeys) (authoritySnapshot, error) {
	if s == nil || s.writer == nil || ctx == nil {
		return authoritySnapshot{}, controller.ErrInvalidRequest
	}
	reply, err := s.txn(ctx).Then(clientv3.OpGet(keys.current), clientv3.OpGet(keys.identity),
		clientv3.OpGet(keys.history, clientv3.WithPrefix(), clientv3.WithLimit(1), clientv3.WithKeysOnly())).Commit()
	if err != nil {
		return authoritySnapshot{}, controller.ErrOutcomeUnknown
	}
	records, err := transactionReads(reply.Responses, 3)
	if err != nil {
		return authoritySnapshot{}, controller.ErrOutcomeUnknown
	}
	current, err := readCurrent(records[0])
	if err != nil || (current.Revision == 0) != (records[1] == nil && records[2] == nil) {
		return authoritySnapshot{}, controller.ErrOutcomeUnknown
	}
	state := authoritySnapshot{current: current, currentPublished: current.Revision != 0}
	if current.Revision == 0 {
		return state, nil
	}
	history := keysFor(s.root, controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID}, current.Revision, current.WorkID)
	names := []string{history.version, history.work, history.audit, releaseKey(history)}
	proof, err := s.txn(ctx).Then(clientv3.OpGet(history.version), clientv3.OpGet(history.work),
		clientv3.OpGet(history.audit), clientv3.OpGet(releaseKey(history))).Commit()
	if err != nil {
		return authoritySnapshot{}, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(proof.Responses, len(names))
	if err != nil || rows[0] == nil {
		return authoritySnapshot{}, controller.ErrOutcomeUnknown
	}
	state.references = make([]observedRecord, 0, len(names))
	for i, name := range names {
		state.references = append(state.references, observedRecord{key: name, kv: rows[i]})
	}
	return state, nil
}

// CurrentObjectLibrary reads the published configuration revision with its
// verified release. It is an internal control-writer read used by the refresh
// coordinator, not an actor-authorized API read.
func (s *Store) CurrentObjectLibrary(ctx context.Context, tenant, library string) (domain.ObjectLibraryIntent, uint64, string, error) {
	var empty domain.ObjectLibraryIntent
	scope := domain.ObjectLibraryScope{TenantID: tenant, LibraryID: library}
	if s == nil || s.writer == nil || ctx == nil || !scope.Valid() {
		return empty, 0, "", controller.ErrInvalidRequest
	}
	resource := domain.ObjectLibraryResourceID(tenant, library)
	request := controller.AtomicCommit{TenantID: tenant, ResourceID: resource}
	keys := keysFor(s.root, request, 0, "")
	state, err := s.readInternalAuthorityScope(ctx, request, keys)
	if err != nil {
		return empty, 0, "", err
	}
	if state.current.Revision == 0 {
		return empty, 0, "", controller.ErrIntentNotFound
	}
	version, plan, err := s.objectLibraryCurrentVersion(ctx, tenant, resource, state)
	if err != nil || plan.Resolved.Library.LibraryID != library {
		return empty, 0, "", controller.ErrOutcomeUnknown
	}
	return plan.Resolved.Library, version.Revision, version.Digest, nil
}

func (s *Store) PreviewObjectLibraryCompilation(ctx context.Context, request controller.AtomicCommit) (controller.ObjectLibraryPreview, error) {
	var empty controller.ObjectLibraryPreview
	if request.ExpectedRevision != 0 && request.BaselineReadFence != request.AuthorizationFence {
		return empty, controller.ErrAuthorizationUnknown
	}
	prepared, err := s.compileObjectLibrary(ctx, request)
	if err != nil {
		return empty, err
	}
	keys := keysFor(s.root, request, 0, "")
	conditions := append(s.authConditions(keys, request.AuthorizationFence), prepared.conditions...)
	proof, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(proof.Responses, 2)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	if !validFence(rows[0], rows[1], request) {
		return empty, controller.ErrAuthorizationChanged
	}
	if !proof.Succeeded {
		return empty, controller.ErrPlanConflict
	}
	return controller.ObjectLibraryPreview{Compilation: prepared.artifact, PlanHash: prepared.hash, InputGeneration: prepared.generation}, nil
}

func (s *Store) prepareObjectLibraryRelease(ctx context.Context, request controller.AtomicCommit, keys commitKeys, next uint64, workID string) (preparedRelease, error) {
	var result preparedRelease
	if next != request.ExpectedRevision+1 || request.PlanHash == "" {
		return result, controller.ErrPlanConflict
	}
	prepared, err := s.compileObjectLibrary(ctx, request)
	if err != nil {
		return result, err
	}
	if prepared.hash != request.PlanHash {
		return result, controller.ErrPlanConflict
	}
	result.conditions, result.artifactDigest = prepared.conditions, digestBytes(prepared.artifact)
	result.record = releaseRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, WorkID: workID, Revision: next, InputGeneration: prepared.generation, PlanHash: prepared.hash, Artifact: prepared.artifact}
	if len(prepared.artifact) > maxReleaseArtifact {
		result.record.ObjectDigest, result.record.ObjectSize, result.record.Artifact = result.artifactDigest, len(prepared.artifact), nil
		if s.releaseObjects == nil || s.releaseObjects.Stage(ctx, result.record.objectReference(), prepared.artifact) != nil {
			return preparedRelease{}, controller.ErrOutcomeUnknown
		}
	}
	encoded, err := json.Marshal(result.record)
	if err != nil {
		return preparedRelease{}, controller.ErrPlanRejected
	}
	result.encoded = string(encoded)
	return result, nil
}

func (s *Store) LookupObjectLibrary(ctx context.Context, request controller.AtomicIntentRead, library string) (controller.CurrentIntentRecord, bool, error) {
	var empty controller.CurrentIntentRecord
	if s == nil || s.writer == nil || ctx == nil || !(domain.ObjectLibraryScope{TenantID: request.TenantID, LibraryID: library}).Valid() || request.ResourceID != domain.ObjectLibraryResourceID(request.TenantID, library) {
		return empty, false, controller.ErrInvalidRequest
	}
	scope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: "object-library-read", AuthorizationFence: request.AuthorizationFence}
	keys := keysFor(s.root, scope, 0, "")
	state, err := s.readAuthorityScope(ctx, scope, keys, nil, false)
	if err != nil {
		return empty, false, err
	}
	var result controller.CurrentIntentRecord
	found := state.current.Revision != 0
	if found {
		version, plan, err := s.objectLibraryCurrentVersion(ctx, request.TenantID, request.ResourceID, state)
		if err != nil || plan.Resolved.Library.LibraryID != library {
			return empty, false, controller.ErrOutcomeUnknown
		}
		result = controller.CurrentIntentRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, Revision: version.Revision, Digest: version.Digest, Content: bytes.Clone(version.Content)}
	}
	conditions := append(s.authConditions(keys, request.AuthorizationFence), scopeConditions(keys, state)...)
	proof, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Else(clientv3.OpGet(keys.fence), clientv3.OpGet(keys.epoch)).Commit()
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	rows, err := transactionReads(proof.Responses, 2)
	if err != nil {
		return empty, false, controller.ErrOutcomeUnknown
	}
	if !validFence(rows[0], rows[1], scope) {
		return empty, false, controller.ErrAuthorizationChanged
	}
	if !proof.Succeeded {
		return empty, false, controller.ErrOutcomeUnknown
	}
	return result, found, nil
}
