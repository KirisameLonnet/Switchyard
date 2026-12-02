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

type preparedEgressTargetCompilation struct {
	artifact   []byte
	hash       string
	generation uint64
	conditions []clientv3.Cmp
}

func (s *Store) compileEgressTarget(ctx context.Context, request controller.AtomicCommit) (preparedEgressTargetCompilation, error) {
	var empty preparedEgressTargetCompilation
	if s == nil || s.writer == nil || ctx == nil || request.ExpectedRevision == math.MaxUint64 {
		return empty, controller.ErrInvalidRequest
	}
	target, err := compiler.ParseEgressTargetIntent(request.TenantID, request.Content)
	if err != nil || request.ResourceID != domain.EgressTargetResourceID(target.TenantID, target.EgressID) {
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
	conditions = append(conditions, recordCondition(egressRegistrationMetadata(keys)+"-archived", nil))
	var baseline *compiler.EgressTargetBaseline
	if state.current.Revision != 0 {
		version, _, err := s.egressTargetCurrentVersion(ctx, request.TenantID, request.ResourceID, state)
		if err != nil {
			return empty, err
		}
		baseline = &compiler.EgressTargetBaseline{Revision: version.Revision, Digest: version.Digest, Content: bytes.Clone(version.Content)}
	}
	input, sourcePins, err := s.readEgressTargetInput(ctx, request, target)
	if err != nil {
		return empty, err
	}
	facts, identityPins, err := s.readEgressTargetInterface(ctx, request, target)
	if err != nil {
		return empty, err
	}
	conditions = append(conditions, sourcePins...)
	conditions = append(conditions, identityPins...)
	artifact, hash, err := s.compile(ctx, compileworker.Request{Kind: compileworker.EgressTarget, OperationID: request.RequestID,
		TenantID: request.TenantID, ResourceID: request.ResourceID, Revision: request.ExpectedRevision + 1,
		Candidate: request.Content, EgressBaseline: baseline, EgressFacts: &facts, Inputs: &input})
	if err != nil {
		return empty, err
	}
	if len(artifact) > maxReleaseArtifact && s.releaseObjects == nil {
		return empty, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unsupported-capability", Field: "storage.releaseObjects", Details: "large egress target configuration storage is unavailable"})
	}
	return preparedEgressTargetCompilation{artifact: artifact, hash: hash, generation: input.Generation, conditions: conditions}, nil
}

func (s *Store) egressTargetCurrentVersion(ctx context.Context, tenant, resource string, state authoritySnapshot) (versionRecord, compiler.EgressTargetCompilation, error) {
	var version versionRecord
	var release releaseRecord
	var empty compiler.EgressTargetCompilation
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
	plan, err := compiler.VerifyEgressTargetRelease(raw, tenant, resource, release.PlanHash)
	if err != nil || version.Revision != state.current.Revision || plan.Revision != version.Revision || !bytes.Equal(plan.CandidateJSON, version.Content) || plan.Resolved.Intent.Input.Generation != release.InputGeneration {
		return versionRecord{}, empty, controller.ErrOutcomeUnknown
	}
	return version, plan, nil
}

func (s *Store) PreviewEgressTargetCompilation(ctx context.Context, request controller.AtomicCommit) (controller.EgressTargetPreview, error) {
	var empty controller.EgressTargetPreview
	if request.ExpectedRevision != 0 && request.BaselineReadFence != request.AuthorizationFence {
		return empty, controller.ErrAuthorizationUnknown
	}
	prepared, err := s.compileEgressTarget(ctx, request)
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
	return controller.EgressTargetPreview{Compilation: prepared.artifact, PlanHash: prepared.hash, InputGeneration: prepared.generation}, nil
}

func (s *Store) prepareEgressTargetRelease(ctx context.Context, request controller.AtomicCommit, keys commitKeys, next uint64, workID string) (preparedRelease, error) {
	var result preparedRelease
	if next != request.ExpectedRevision+1 || request.PlanHash == "" {
		return result, controller.ErrPlanConflict
	}
	prepared, err := s.compileEgressTarget(ctx, request)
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

func (s *Store) LookupEgressTarget(ctx context.Context, request controller.AtomicIntentRead, target string) (controller.EgressTargetRecord, bool, error) {
	var empty controller.EgressTargetRecord
	if s == nil || s.writer == nil || ctx == nil || !(domain.EgressTargetScope{TenantID: request.TenantID, EgressID: target}).Valid() || request.ResourceID != domain.EgressTargetResourceID(request.TenantID, target) {
		return empty, false, controller.ErrInvalidRequest
	}
	scope := controller.AtomicCommit{TenantID: request.TenantID, ResourceID: request.ResourceID, ActorID: "egress-target-read", AuthorizationFence: request.AuthorizationFence}
	keys := keysFor(s.root, scope, 0, "")
	state, err := s.readAuthorityScope(ctx, scope, keys, nil, false)
	if err != nil {
		return empty, false, err
	}
	var result controller.EgressTargetRecord
	found := state.current.Revision != 0
	if found {
		version, plan, err := s.egressTargetCurrentVersion(ctx, request.TenantID, request.ResourceID, state)
		if err != nil || plan.Resolved.Intent.EgressID != target {
			return empty, false, controller.ErrOutcomeUnknown
		}
		encoded, err := json.Marshal(plan)
		if err != nil {
			return empty, false, controller.ErrOutcomeUnknown
		}
		result = controller.EgressTargetRecord{CurrentIntentRecord: controller.CurrentIntentRecord{TenantID: request.TenantID, ResourceID: request.ResourceID, Revision: version.Revision, Digest: version.Digest, Content: bytes.Clone(version.Content)}, PlanHash: plan.PlanHash, Compilation: encoded}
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
