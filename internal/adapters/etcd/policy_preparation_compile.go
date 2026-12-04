package etcd

import (
	"bytes"
	"context"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

// usePolicyPreparation selects a completed node preflight for the exact
// candidate and returns operations to promote it atomically with publication.
func (s *Store) usePolicyPreparation(ctx context.Context, keys commitKeys, r controller.AtomicCommit, baseline domain.CompilationInputs) (
	domain.CompilationInputs, []clientv3.Cmp, []clientv3.Op, *pendingPFContinuation, error,
) {
	if _, supported := compiler.PolicyPreparationScope(baseline); !supported {
		guard, err := s.devicePolicyPublicationGuard(ctx, r)
		if err != nil {
			return baseline, nil, nil, nil, err
		}
		inputs, checks, writes, err := s.useMeshDNSGroups(ctx, keys, r, baseline, guard)
		return inputs, checks, writes, nil, err
	}
	fail := func(err error) (domain.CompilationInputs, []clientv3.Cmp, []clientv3.Op, *pendingPFContinuation, error) {
		return domain.CompilationInputs{}, nil, nil, nil, err
	}
	candidateKey := preparationCandidateKey(keys, r.ActorID, r.Content)
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, nil, []clientv3.Op{clientv3.OpGet(candidateKey)})
	if err != nil {
		return fail(err)
	}
	candidate := oneWorkListRow(rows[0])
	if candidate == nil {
		guard, err := s.devicePolicyPublicationGuard(ctx, r)
		return baseline, guard, nil, nil, err
	}
	id := string(candidate.Value)
	if !durableAuthRecord(candidate, 64) || !validDigest(id) {
		return fail(controller.ErrOutcomeUnknown)
	}
	pins := []clientv3.Cmp{recordCondition(candidateKey, candidate)}
	prefix := policyPreparationPrefix(keys)
	jobKey, resultKey := prefix+"jobs/"+id, prefix+"results/"+id
	inputKey := inputsKey(keys)
	fenceKey := inputFenceKey(inputKey)
	rows, err = s.readAuthorizedWorkRanges(ctx, r, keys, pins, []clientv3.Op{
		clientv3.OpGet(jobKey), clientv3.OpGet(resultKey), clientv3.OpGet(inputKey), clientv3.OpGet(fenceKey),
	})
	if err != nil {
		return fail(err)
	}
	jobRow, resultRow, baseRow, fenceRow := oneWorkListRow(rows[0]), oneWorkListRow(rows[1]), oneWorkListRow(rows[2]), oneWorkListRow(rows[3])
	record, err := decodePreparationJob(jobRow, r.TenantID, r.ResourceID, id)
	if err != nil {
		return fail(controller.ErrOutcomeUnknown)
	}
	job := record.Job
	_, device := job.DevicePolicyDeployment()
	if len(job.DevicePolicy) != 0 && !device {
		return fail(preparationRequired())
	}
	if baseRow == nil || mustEncodeCompilationInputs(baseline) != string(baseRow.Value) || job.InputsSHA256 != digestBytes(baseRow.Value) ||
		!job.LiveAt(time.Now()) || record.Fence != r.AuthorizationFence || r.ExpectedRevision != job.BaseRevision ||
		r.ActorID != job.ActorID || !bytes.Equal(job.Candidate, r.Content) {
		return fail(preparationRequired())
	}
	if resultRow == nil {
		return fail(preparationRequired())
	}
	signer, issuerPins, err := s.policyPreparationSigner(ctx, job.Scope, job.Admission, "")
	if err != nil {
		return fail(err)
	}
	pins = append(pins, issuerPins...)
	proof, err := verifyPreparationResult(job, resultRow, signer)
	if err != nil {
		return fail(controller.ErrOutcomeUnknown)
	}
	if device {
		projection, err := compiler.DecodeDevicePolicyPreparation(job)
		if err != nil {
			return fail(err)
		}
		if projection.OPNsense != nil && projection.OPNsense.Continuation != nil {
			if !durableAuthRecord(fenceRow, 128) || string(fenceRow.Value) != inputFenceValue(baseline.Generation, baseRow.Value) {
				return fail(controller.ErrOutcomeUnknown)
			}
			continuation, basisPins, err := s.makePFContinuationPublication(ctx, r, job, proof)
			if err != nil {
				return fail(publicPFContinuationError(err))
			}
			pins = append(pins, basisPins...)
			pins = append(pins, recordCondition(jobKey, jobRow), recordCondition(resultKey, resultRow),
				recordCondition(inputKey, baseRow), recordCondition(fenceKey, fenceRow))
			usePins, writes, err := s.prepareDevicePolicyPublication(ctx, r, job, r.ExpectedRevision+1, makeWorkID(r.TenantID, r.IdempotencyKey))
			if err != nil {
				return fail(err)
			}
			return baseline, uniqueDevicePolicyGuards(append(pins, usePins...)), writes, continuation, nil
		}
	}
	prepared, err := compilationInputsFromPreparation(job, proof)
	if err != nil {
		return fail(preparationRequired())
	}
	if !durableAuthRecord(fenceRow, 128) || string(fenceRow.Value) != inputFenceValue(baseline.Generation, baseRow.Value) {
		return fail(controller.ErrOutcomeUnknown)
	}
	raw := mustEncodeCompilationInputs(prepared)
	if len(raw) > maxCompilationInputs {
		return fail(controller.ErrPlanRejected)
	}
	historical := inputGenerationKey(inputKey, prepared.Generation)
	pins = append(pins, recordCondition(jobKey, jobRow), recordCondition(resultKey, resultRow), recordCondition(inputKey, baseRow),
		recordCondition(fenceKey, fenceRow), clientv3.Compare(clientv3.Version(historical), "=", 0))
	writes := []clientv3.Op{
		clientv3.OpPut(inputKey, raw), clientv3.OpPut(historical, raw),
		clientv3.OpPut(fenceKey, inputFenceValue(prepared.Generation, []byte(raw))),
	}
	if !device {
		guard, err := s.devicePolicyPublicationGuard(ctx, r)
		if err != nil {
			return fail(err)
		}
		return prepared, append(pins, guard...), writes, nil, nil
	}
	usePins, useWrites, err := s.prepareDevicePolicyPublication(ctx, r, job, r.ExpectedRevision+1, makeWorkID(r.TenantID, r.IdempotencyKey))
	if err != nil {
		return fail(err)
	}
	return prepared, uniqueDevicePolicyGuards(append(pins, usePins...)), append(writes, useWrites...), nil, nil
}

func preparationRequired() error {
	return controller.RejectCompilation(compiler.CompileDiagnostic{Code: "native-preparation-required", Details: "a current successful node preflight is required"})
}
