package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"math"

	clientv3 "go.etcd.io/etcd/client/v3"
	"switchyard/internal/compiler"
	"switchyard/internal/compileworker"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type preparedBindingCompilation struct {
	artifact   []byte
	hash       string
	generation uint64
	change     domain.RoleBindingChange
	conditions []clientv3.Cmp
}

func scopeConditions(keys commitKeys, state authoritySnapshot) []clientv3.Cmp {
	conditions := []clientv3.Cmp{recordCondition(keys.current, state.currentKV), recordCondition(keys.identity, state.identityKV)}
	if state.currentKV == nil {
		conditions = append(conditions, clientv3.Compare(clientv3.Version(keys.history), "=", 0).WithPrefix())
	}
	for _, record := range state.references {
		conditions = append(conditions, recordCondition(record.key, record.kv))
	}
	return conditions
}

func (s *Store) readBindingPolicy(ctx context.Context, request controller.AtomicCommit, reference domain.RoleBindingPolicy) (domain.Snapshot, []clientv3.Cmp, error) {
	var empty domain.Snapshot
	if request.PolicyReadFence != request.AuthorizationFence || reference.TenantID != request.TenantID {
		return empty, nil, controller.ErrAuthorizationUnknown
	}
	scope := request
	scope.ResourceID = reference.ResourceID
	keys := keysFor(s.root, scope, 0, "")
	state, err := s.readAuthorityScope(ctx, scope, keys, nil, false)
	if err != nil {
		return empty, nil, err
	}
	if state.current.Revision < reference.Revision {
		return empty, nil, controller.ErrPlanRejected
	}
	target := keysFor(s.root, scope, reference.Revision, "")
	conditions := append(s.authConditions(keys, request.AuthorizationFence), recordCondition(keys.identity, state.identityKV))
	archiveKey := policyPackageArchiveKey(s.root, reference.TenantID, reference.ResourceID)
	first, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(target.version), clientv3.OpGet(target.workIndex), clientv3.OpGet(archiveKey)).Commit()
	if err != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if !first.Succeeded {
		return empty, nil, controller.ErrAuthorizationChanged
	}
	rows, err := transactionReads(first.Responses, 3)
	if err != nil || !durableAuthRecord(rows[0], 2*maxIntentBytes) || !immutableKV(rows[0]) || !durableAuthRecord(rows[1], 1024) || !immutableKV(rows[1]) || rows[0].CreateRevision != rows[1].CreateRevision {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if rows[2] != nil {
		return empty, nil, controller.ErrPlanConflict
	}
	var version versionRecord
	if decode(rows[0].Value, &version) != nil || version.TenantID != reference.TenantID || version.ResourceID != reference.ResourceID || version.Revision != reference.Revision || digestBytes(version.Content) != version.Digest {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	if version.Digest != reference.Digest {
		return empty, nil, controller.ErrPlanRejected
	}
	workID := string(rows[1].Value)
	if !validWorkID(workID) {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	target = keysFor(s.root, scope, reference.Revision, workID)
	conditions = append(conditions, recordCondition(target.version, rows[0]), recordCondition(target.workIndex, rows[1]), recordCondition(archiveKey, nil))
	// The resource-scoped immutable version and its atomically created work
	// index establish the tenant-global work reference before reading audit.
	history, err := s.txn(ctx).If(conditions...).Then(clientv3.OpGet(target.work), clientv3.OpGet(target.audit), clientv3.OpGet(releaseKey(target))).Commit()
	if err != nil || !history.Succeeded {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	proof, err := transactionReads(history.Responses, 3)
	if err != nil || verifyHistory(append(rows[:1:1], proof...), reference.TenantID, reference.ResourceID, reference.Revision, workID, reference.Digest, "") != nil {
		return empty, nil, controller.ErrOutcomeUnknown
	}
	for index, key := range []string{target.work, target.audit, releaseKey(target)} {
		conditions = append(conditions, recordCondition(key, proof[index]))
	}
	// Advancing a template does not replace this immutable version. Retain
	// the identity and exact history; require the resource to remain present.
	conditions = append(conditions, clientv3.Compare(clientv3.Version(keys.current), ">", 0))
	libraries, err := s.pinPolicyObjectLibraries(ctx, scope, version.Content)
	if errors.Is(err, domain.ErrObjectLibraryArchived) {
		return empty, nil, controller.ErrPlanConflict
	}
	if err != nil {
		return empty, nil, err
	}
	conditions = append(conditions, libraries...)
	return domain.Snapshot{Kind: domain.SnapshotIntent, Version: compiler.RoleBindingPolicySnapshotVersion(reference), Digest: reference.Digest, Content: append([]byte(nil), version.Content...)}, conditions, nil
}

func (s *Store) compileRoleBinding(ctx context.Context, request controller.AtomicCommit) (preparedBindingCompilation, error) {
	var empty preparedBindingCompilation
	if s == nil || s.writer == nil || ctx == nil || request.ExpectedRevision == math.MaxUint64 || !domain.IsRoleBindingResourceID(request.ResourceID) {
		return empty, controller.ErrInvalidRequest
	}
	binding, err := compiler.ParseRoleBindingIntent(request.TenantID, request.Content)
	if err != nil || domain.RoleBindingResourceID(binding.Subject) != request.ResourceID {
		return empty, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, request, 0, "")
	inputs, conditions, err := s.readCompilationScope(ctx, request, keys, request.ExpectedRevision)
	if err != nil {
		return empty, err
	}
	if inputs.Generation == 0 {
		return empty, controller.ErrPlanConflict
	}
	state, err := s.readAuthorityScope(ctx, request, keys, nil, false)
	if err != nil {
		return empty, err
	}
	if state.current.Revision != request.ExpectedRevision {
		return empty, controller.ErrRevisionConflict
	}
	conditions = append(conditions, scopeConditions(keys, state)...)
	var baseline *domain.RoleBindingVersion
	if state.current.Revision != 0 {
		if !state.currentPublished {
			return empty, controller.ErrOutcomeUnknown
		}
		currentKeys := keysFor(s.root, request, state.current.Revision, state.current.WorkID)
		var version versionRecord
		var publication releaseRecord
		for _, ref := range state.references {
			if ref.key == currentKeys.version {
				if decode(ref.kv.Value, &version) != nil {
					return empty, controller.ErrOutcomeUnknown
				}
			}
			if ref.key == releaseKey(currentKeys) {
				if decode(ref.kv.Value, &publication) != nil {
					return empty, controller.ErrOutcomeUnknown
				}
			}
		}
		previous, err := compiler.ParseRoleBindingIntent(request.TenantID, version.Content)
		if err != nil {
			return empty, controller.ErrOutcomeUnknown
		}
		raw, valid := s.releaseBytes(ctx, publication)
		if !valid {
			return empty, controller.ErrOutcomeUnknown
		}
		old, err := compiler.VerifyRoleBindingRelease(raw, request.TenantID, request.ResourceID, publication.PlanHash)
		if err != nil || old.IR.Revision != state.current.Revision || digestBytes(old.IR.BindingJSON) != version.Digest {
			return empty, controller.ErrOutcomeUnknown
		}
		currentFacts, err := compiler.ReadLinuxAggregateBindingInputs(inputs)
		if err != nil {
			return empty, controller.RejectCompilation(err)
		}
		if !sameRoleBindingAttachment(old.NativePlans[0].Program, currentFacts.Lease) {
			return empty, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "ownership-conflict", Field: "capabilities.nodes", Details: "the published binding attachment cannot be silently replaced"})
		}
		digest, err := previous.Digest()
		if err != nil {
			return empty, controller.ErrOutcomeUnknown
		}
		baseline = &domain.RoleBindingVersion{Revision: state.current.Revision, Digest: digest, Intent: previous}
	}
	facts, err := s.pinRoleBindingFacts(ctx, inputs, inputs, !binding.Managed)
	if err != nil {
		if errors.Is(err, domain.ErrRoleBindingFacts) {
			return empty, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "stale-input", Field: "binding", Details: "the role's native identity or dedicated ownership is no longer current"})
		}
		return empty, err
	}
	if len(facts.writes) != 0 {
		return empty, controller.ErrOutcomeUnknown
	}
	conditions = append(conditions, facts.conditions...)
	var policy *domain.Snapshot
	if binding.Managed {
		snapshot, proof, err := s.readBindingPolicy(ctx, request, *binding.Policy)
		if err != nil {
			return empty, err
		}
		policy = &snapshot
		conditions = append(conditions, proof...)
	}
	artifact, hash, err := s.compile(ctx, compileworker.Request{Kind: compileworker.RoleBinding, OperationID: request.RequestID,
		Revision: request.ExpectedRevision + 1, Candidate: request.Content, Inputs: &inputs, BindingBaseline: baseline, BindingPolicy: policy})
	if err != nil {
		return empty, err
	}
	if len(artifact) > controller.MaxWorkArtifactBytes || len(artifact) > maxReleaseArtifact && s.releaseObjects == nil {
		return empty, controller.ErrPlanRejected
	}
	change, err := domain.AssessRoleBindingChange(baseline, request.ExpectedRevision, binding)
	if err != nil {
		return empty, controller.ErrInvalidRequest
	}
	change.ExistingConnections = compiler.BindingRemovalConnectionEffect
	if binding.Managed {
		change.ExistingConnections = compiler.BindingFilterConnectionEffect
	}
	return preparedBindingCompilation{artifact: artifact, hash: hash, generation: inputs.Generation, change: change, conditions: conditions}, nil
}

func (s *Store) PreviewRoleBindingCompilation(ctx context.Context, request controller.AtomicCommit) (controller.RoleBindingPreview, error) {
	var empty controller.RoleBindingPreview
	if request.ExpectedRevision != 0 && request.BaselineReadFence != request.AuthorizationFence {
		return empty, controller.ErrAuthorizationUnknown
	}
	prepared, err := s.compileRoleBinding(ctx, request)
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
	return controller.RoleBindingPreview{Compilation: prepared.artifact, PlanHash: prepared.hash, Change: prepared.change}, nil
}

func (s *Store) prepareRoleBindingRelease(ctx context.Context, request controller.AtomicCommit, keys commitKeys, next uint64, workID string) (preparedRelease, error) {
	var result preparedRelease
	if next != request.ExpectedRevision+1 || request.PlanHash == "" {
		return result, controller.ErrPlanConflict
	}
	prepared, err := s.compileRoleBinding(ctx, request)
	if err != nil {
		return result, err
	}
	if prepared.hash != request.PlanHash {
		return result, controller.ErrPlanConflict
	}
	result.conditions = prepared.conditions
	result.artifactDigest = digestBytes(prepared.artifact)
	result.record = releaseRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, WorkID: workID, Revision: next, InputGeneration: prepared.generation, PlanHash: prepared.hash, Artifact: prepared.artifact}
	if len(prepared.artifact) > maxReleaseArtifact {
		result.record.ObjectDigest = result.artifactDigest
		result.record.ObjectSize = len(prepared.artifact)
		result.record.Artifact = nil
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
