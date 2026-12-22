package etcd

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

func (s *Store) PollPolicyPreparation(ctx context.Context, scope domain.NodeRecoveryScope, resource string) (*domain.PolicyPreparationJob, error) {
	return s.pollPolicyPreparation(ctx, scope, resource, "")
}

func (s *Store) PollEnrolledPolicyPreparation(ctx context.Context, scope domain.NodeRecoveryScope, resource, certificate string) (*domain.PolicyPreparationJob, error) {
	if !validDigest(certificate) {
		return nil, domain.ErrNodeEnrollmentDenied
	}
	return s.pollPolicyPreparation(ctx, scope, resource, certificate)
}

func (s *Store) pollPolicyPreparation(ctx context.Context, scope domain.NodeRecoveryScope, resource, certificate string) (*domain.PolicyPreparationJob, error) {
	if s == nil || s.writer == nil || !sandboxNodeID(resource) {
		return nil, controller.ErrInvalidRequest
	}
	if _, known := s.writer.head.routedSigner(scope); !known && certificate == "" {
		return nil, controller.ErrForbidden
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: scope.TenantID, ResourceID: resource}, 0, "")
	prefix := policyPreparationPrefix(keys)
	slotKey := prefix + "current"
	response, err := s.txn(ctx).Then(clientv3.OpGet(slotKey)).Commit()
	if err != nil {
		return nil, err
	}
	rows, err := transactionReads(response.Responses, 1)
	if err != nil || rows[0] == nil {
		return nil, err
	}
	slot := rows[0]
	id := string(slot.Value)
	if !durableAuthRecord(slot, 64) || !validDigest(id) {
		return nil, domain.ErrPolicyPreparation
	}
	response, err = s.txn(ctx).If(recordCondition(slotKey, slot)).Then(
		clientv3.OpGet(prefix+"jobs/"+id), clientv3.OpGet(prefix+"results/"+id),
	).Commit()
	if err != nil {
		return nil, err
	}
	if !response.Succeeded {
		return nil, nil
	}
	rows, err = transactionReads(response.Responses, 2)
	if err != nil || rows[1] != nil {
		return nil, err
	}
	record, err := decodePreparationJob(rows[0], scope.TenantID, resource, id)
	if err != nil {
		return nil, err
	}
	job := record.Job
	if job.Scope != scope || !job.LiveAt(time.Now()) {
		return nil, nil
	}
	_, issuerPins, err := s.admitPolicyPreparationRPC(ctx, scope, job.Admission, certificate)
	if err != nil {
		return nil, err
	}
	pins := append(issuerPins,
		recordCondition(slotKey, slot), clientv3.Compare(clientv3.Value(inputsKey(keys)), "=", mustEncodeCompilationInputs(job.Baseline)),
		recordCondition(prefix+"jobs/"+id, rows[0]), recordCondition(prefix+"results/"+id, nil))
	pins = append(pins, pfFirstMeshPreparationGuards(s.root, scope, job.OPNsenseMesh)...)
	if _, _, err := s.pinPreparationHead(ctx, keys, jobScope(record), pins); err != nil {
		return nil, nil
	}
	return &job, nil
}

func (s *Store) ReportPolicyPreparation(ctx context.Context, proof domain.SignedPolicyPreparationResult) error {
	return s.reportPolicyPreparation(ctx, proof, "")
}

func (s *Store) ReportEnrolledPolicyPreparation(ctx context.Context, scope domain.NodeRecoveryScope, certificate string, proof domain.SignedPolicyPreparationResult) error {
	if proof.Result.Scope != scope || !validDigest(certificate) {
		return domain.ErrNodeEnrollmentDenied
	}
	return s.reportPolicyPreparation(ctx, proof, certificate)
}

func (s *Store) reportPolicyPreparation(ctx context.Context, proof domain.SignedPolicyPreparationResult, certificate string) error {
	report := proof.Result
	if s == nil || s.writer == nil || !sandboxNodeID(report.ResourceID) || !validDigest(report.JobID) {
		return domain.ErrPolicyPreparation
	}
	keys := keysFor(s.root, controller.AtomicCommit{TenantID: report.Scope.TenantID, ResourceID: report.ResourceID}, 0, "")
	prefix := policyPreparationPrefix(keys)
	jobKey, resultKey := prefix+"jobs/"+report.JobID, prefix+"results/"+report.JobID
	response, err := s.txn(ctx).Then(clientv3.OpGet(jobKey), clientv3.OpGet(resultKey)).Commit()
	if err != nil {
		return err
	}
	rows, err := transactionReads(response.Responses, 2)
	if err != nil {
		return err
	}
	record, err := decodePreparationJob(rows[0], report.Scope.TenantID, report.ResourceID, report.JobID)
	if err != nil {
		return domain.ErrPolicyPreparation
	}
	signer, issuerPins, err := s.admitPolicyPreparationRPC(ctx, report.Scope, record.Job.Admission, certificate)
	if err != nil {
		return err
	}
	issuerPins = append(issuerPins, pfFirstMeshPreparationGuards(s.root, report.Scope, record.Job.OPNsenseMesh)...)
	if !verifyPreparationSignature(record.Job, proof, signer) {
		return domain.ErrPolicyPreparation
	}
	raw, err := json.Marshal(proof)
	if err != nil || len(raw) > domain.PolicyPreparationPayloadLimit {
		return domain.ErrPolicyPreparation
	}
	if prior := rows[1]; prior != nil {
		if !immutableKV(prior) || prior.Lease != 0 || !bytes.Equal(prior.Value, raw) {
			return domain.ErrPolicyPreparation
		}
		if len(issuerPins) != 0 {
			issuerPins = append(issuerPins, recordCondition(jobKey, rows[0]), recordCondition(resultKey, prior))
			_, err := s.readAuthorizedWorkRanges(ctx, jobScope(record), keys, issuerPins, nil)
			return err
		}
		return nil
	}
	job := record.Job
	if !job.LiveAt(time.Now()) {
		return domain.ErrPolicyPreparation
	}
	if report.FailureCode == "" && job.OpenWrtMesh != nil {
		if !compiler.ValidateOpenWrtMeshPreparation(job, report.Capabilities) {
			slog.Warn("policy preparation result rejected", "job", job.JobID, "resource", job.ResourceID, "node", job.Scope.NodeID, "stage", "validate-openwrt-mesh")
			return domain.ErrPolicyPreparation
		}
	} else if report.FailureCode == "" && job.OPNsenseMesh != nil {
		if !compiler.ValidateOPNsenseMeshPreparation(job, report.Capabilities) {
			slog.Warn("policy preparation result rejected", "job", job.JobID, "resource", job.ResourceID, "node", job.Scope.NodeID, "stage", "validate-opnsense-mesh")
			return domain.ErrPolicyPreparation
		}
	} else if report.FailureCode == "" {
		var continuation bool
		if len(job.DevicePolicy) != 0 {
			projection, err := compiler.DecodeDevicePolicyPreparation(job)
			if err != nil {
				slog.Warn("policy preparation result rejected", "job", job.JobID, "resource", job.ResourceID, "node", job.Scope.NodeID, "stage", "decode-device-policy", "error", err)
				return err
			}
			continuation = projection.OPNsense != nil && projection.OPNsense.Continuation != nil
		}
		if continuation {
			_, verificationPins, err := s.makePFContinuationPublication(ctx, jobScope(record), job, proof)
			if err != nil {
				slog.Warn("policy preparation result rejected", "job", job.JobID, "resource", job.ResourceID, "node", job.Scope.NodeID, "stage", "pf-continuation", "error", err)
				return err
			}
			issuerPins = append(issuerPins, verificationPins...)
		} else {
			prepared, err := compilationInputsFromPreparation(job, proof)
			if err != nil {
				slog.Warn("policy preparation result rejected", "job", job.JobID, "resource", job.ResourceID, "node", job.Scope.NodeID, "stage", "validate-capabilities", "error", err)
				return err
			}
			if _, _, err := s.compileRelease(ctx, prepared, job.BaseRevision+1, job.Candidate, job.OperationID); err != nil {
				slog.Warn("policy preparation result rejected", "job", job.JobID, "resource", job.ResourceID, "node", job.Scope.NodeID, "stage", "compile-release", "error", err)
				return domain.ErrPolicyPreparation
			}
		}
	}
	scope := jobScope(record)
	_, head, err := s.pinPreparationHead(ctx, keys, scope, nil)
	if err != nil {
		return err
	}
	pins := append(s.authConditions(keys, record.Fence), head, recordCondition(jobKey, rows[0]),
		clientv3.Compare(clientv3.Value(prefix+"current"), "=", job.JobID),
		clientv3.Compare(clientv3.Value(inputsKey(keys)), "=", mustEncodeCompilationInputs(job.Baseline)),
		clientv3.Compare(clientv3.Version(resultKey), "=", 0))
	pins = append(pins, issuerPins...)
	if !job.LiveAt(time.Now()) {
		return domain.ErrPolicyPreparation
	}
	result, err := s.txn(ctx).If(pins...).Then(clientv3.OpPut(resultKey, string(raw))).Else(clientv3.OpGet(resultKey)).Commit()
	if err != nil {
		return err
	}
	if result.Succeeded {
		return nil
	}
	existing, err := transactionReads(result.Responses, 1)
	if err == nil && immutableKV(existing[0]) && existing[0].Lease == 0 && bytes.Equal(existing[0].Value, raw) {
		if len(issuerPins) != 0 {
			issuerPins = append(issuerPins, recordCondition(resultKey, existing[0]))
			_, err := s.readAuthorizedWorkRanges(ctx, scope, keys, issuerPins, nil)
			return err
		}
		return nil
	}
	return domain.ErrPolicyPreparation
}

func mustEncodeCompilationInputs(inputs domain.CompilationInputs) string {
	raw, _ := json.Marshal(inputs)
	return string(raw)
}

func compilationInputsFromPreparation(job domain.PolicyPreparationJob, proof domain.SignedPolicyPreparationResult) (domain.CompilationInputs, error) {
	var empty domain.CompilationInputs
	if job.IsMesh() {
		return empty, domain.ErrPolicyPreparation
	}
	if len(job.DevicePolicy) != 0 && proof.Result.FailureCode == "" {
		projection, err := compiler.DecodeDevicePolicyPreparation(job)
		if err != nil {
			return empty, err
		}
		return projection.CompilationInputs(job.Baseline, proof.Result.Capabilities)
	}
	if proof.Result.FailureCode != "" || job.Baseline.Generation == math.MaxUint64 ||
		!compiler.ValidatePolicyPreparation(job, proof.Result.Capabilities) {
		return empty, domain.ErrPolicyPreparation
	}
	inputs := job.Baseline
	inputs.Generation++
	inputs.Capabilities = domain.Snapshot{Kind: domain.SnapshotCapabilities, Version: "preparation-" + job.JobID,
		Content: proof.Result.Capabilities, Digest: digestBytes(proof.Result.Capabilities)}
	return inputs, nil
}
