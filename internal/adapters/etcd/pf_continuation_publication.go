package etcd

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

type pfContinuationIntent struct {
	Assignment stagedRouteAssignment     `json:"assignment"`
	Reporter   domain.RoleBindingSubject `json:"reporter"`
}

type pendingPFContinuation struct {
	intent      pfContinuationIntent
	artifact    []byte
	hash        string
	predecessor pfContinuationBasis
}

func pfContinuationIntentKey(root string, scope domain.NodeRecoveryScope) string {
	return routeStageScopeKey(root, scope) + "/pf-continuation"
}

func pfContinuationIntentHistory(root string, scope domain.NodeRecoveryScope, work string) string {
	return pfContinuationIntentKey(root, scope) + "/works/" + component(work)
}

func (s *Store) makePFContinuationPublication(ctx context.Context, request controller.AtomicCommit, job domain.PolicyPreparationJob,
	proof domain.SignedPolicyPreparationResult,
) (*pendingPFContinuation, []clientv3.Cmp, error) {
	projection, err := compiler.DecodeDevicePolicyPreparation(job)
	if err != nil || projection.OPNsense == nil || projection.OPNsense.Continuation == nil {
		return nil, nil, domain.ErrPolicyPreparation
	}
	batch, device := job.DevicePolicyDeployment()
	if !device || len(batch.Rows) == 0 {
		return nil, nil, domain.ErrPolicyPreparation
	}
	subject := batch.Rows[0].Binding.Subject
	basis, pins, err := s.pinDevicePolicyContinuation(ctx, request, job.Scope, subject)
	if err != nil {
		return nil, nil, err
	}
	if basis == nil || !reflect.DeepEqual(basis.preflight, *projection.OPNsense.Continuation) {
		return nil, nil, domain.ErrPFContinuationInactive
	}
	resolved, err := compiler.ResolvePreparationIntent(job)
	if err != nil {
		return nil, nil, err
	}
	local, err := compiler.PFContinuationLocalProgram(projection, resolved)
	if err != nil {
		return nil, nil, err
	}
	facts, err := compiler.DecodePFContinuationNativePreparation(proof.Result.Capabilities)
	if err != nil || proof.Result.FailureCode != "" {
		return nil, nil, domain.ErrPolicyPreparation
	}
	a := basis.assignment.Assignment
	if a.Fence == math.MaxUint64 || a.DeploymentInputGeneration() == math.MaxUint64 {
		return nil, nil, domain.ErrPFContinuationInactive
	}
	projected, err := compiler.PFContinuationProjectionFor(basis.publication.raw, a, basis.preflight, local, facts)
	if err != nil {
		return nil, nil, err
	}
	digest, err := basis.preflight.Predecessor.Digest()
	if err != nil {
		return nil, nil, err
	}
	release := compiler.PFContinuationLocalRelease{SchemaVersion: compiler.PFContinuationLocalReleaseSchema, Scope: job.Scope,
		ResourceID: request.ResourceID, Revision: job.BaseRevision + 1, InputGeneration: job.Baseline.Generation,
		CandidateDigest: digestBytes(job.Candidate), Mesh: a.Release, PredecessorDigest: digest, Projection: projected}
	artifact, hash, err := release.Encode()
	if err != nil || len(artifact) > maxReleaseArtifact {
		return nil, nil, controller.ErrPlanRejected
	}
	raw, err := json.Marshal(projected)
	if err != nil {
		return nil, nil, controller.ErrPlanRejected
	}
	projectedDigest, scopedHash, retained := compiler.PFContinuationDigests(raw, a.Release, a.Scope)
	generation := a.DeploymentInputGeneration() + 1
	a.ProjectedArtifactDigest, a.PredecessorDigest, a.TakeoverDigest = projectedDigest, digest, ""
	a.Fence, a.ExpectedRevision = a.Fence+1, a.Release.Revision
	a.PFContinuation = domain.PFRouteContinuation{InputGeneration: generation, PlanHash: scopedHash,
		RetainedMeshDigest: retained, LocalRelease: domain.RouteStageRelease{ResourceID: request.ResourceID, Revision: release.Revision,
			WorkID: makeWorkID(request.TenantID, request.IdempotencyKey), InputGeneration: release.InputGeneration,
			PlanHash: hash, ArtifactDigest: digestBytes(artifact)}}
	verified, err := compiler.CompilePFContinuation(basis.publication.raw, projected, a, basis.evidence, time.Now())
	if err != nil {
		return nil, nil, err
	}
	intent := pfContinuationIntent{Assignment: stagedRouteAssignment{Assignment: a, Projection: verified,
		PredecessorOperation: basis.preflight.Predecessor.Receipt.Permit.OperationID, PredecessorRevision: basis.watermark.ModRevision},
		Reporter: subject}
	return &pendingPFContinuation{intent: intent, artifact: artifact, hash: hash, predecessor: *basis}, pins, nil
}

func (s *Store) preparePFContinuationIntent(ctx context.Context, p pendingPFContinuation, workID string,
) ([]clientv3.Cmp, []clientv3.Op, error) {
	assignment := p.intent.Assignment.Assignment
	local := assignment.PFContinuation.LocalRelease
	if local.WorkID != workID || !p.predecessor.checks.fresh() {
		return nil, nil, controller.ErrPlanConflict
	}
	key := pfContinuationIntentKey(s.root, assignment.Scope)
	history := pfContinuationIntentHistory(s.root, assignment.Scope, workID)
	view, err := s.txn(ctx).Then(clientv3.OpGet(key), clientv3.OpGet(history)).Commit()
	if err != nil {
		return nil, nil, err
	}
	rows, err := transactionReads(view.Responses, 2)
	if err != nil || rows[1] != nil {
		return nil, nil, controller.ErrOutcomeUnknown
	}
	if rows[0] != nil {
		var prior pfContinuationIntent
		if decode(rows[0].Value, &prior) != nil || prior.Assignment.Assignment != p.predecessor.assignment.Assignment {
			return nil, nil, controller.RejectCompilation(domain.ErrPFContinuationInactive)
		}
	}
	data, err := json.Marshal(p.intent)
	if err != nil || len(data) > routeStageRecordLimit {
		return nil, nil, controller.ErrPlanRejected
	}
	guards := []clientv3.Cmp{pfScopeNotRetired(s.root, assignment.Scope), recordCondition(key, rows[0]), recordCondition(history, nil)}
	return guards, []clientv3.Op{clientv3.OpPut(key, string(data)), clientv3.OpPut(history, string(data))}, nil
}
