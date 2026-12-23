package etcd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/compiler"
	"switchyard/internal/controller"
	"switchyard/internal/domain"
)

var ErrPreparationNotFound = errors.New("native policy preparation not found")
var ErrPreparationBusy = errors.New("a native policy preparation is in progress")

type preparedPolicyJob struct {
	Job   domain.PolicyPreparationJob   `json:"job"`
	Fence domain.AuthFencePreconditions `json:"authorizationFence"`
}

type PolicyPreparationView struct {
	JobID, State, NodeID, ExpiresAt, FailureCode string
	FailureSummary                               string
}

func policyPreparationPrefix(keys commitKeys) string { return keys.current + "-policy-preparation/" }

func encodeKeyParts(parts ...string) string {
	raw, _ := json.Marshal(parts)
	return digestBytes(raw)
}

func preparationCandidateKey(keys commitKeys, actor string, content []byte) string {
	return policyPreparationPrefix(keys) + "candidates/" + encodeKeyParts(actor, digestBytes(content))
}

func validPolicyPreparationScope(r controller.AtomicCommit) bool {
	return sandboxNodeID(r.TenantID) && sandboxNodeID(r.ResourceID) && sandboxNodeID(r.ActorID) &&
		r.AuthorizationFence.TenantID == r.TenantID &&
		r.AuthorizationFence.FenceRevision > 0 && r.AuthorizationFence.FenceRevision <= math.MaxInt64 &&
		r.AuthorizationFence.EpochRevision > 0 && r.AuthorizationFence.EpochRevision <= math.MaxInt64 &&
		!domain.IsRoleBindingResourceID(r.ResourceID) && !domain.IsObjectLibraryResourceID(r.ResourceID) && !domain.IsEgressTargetResourceID(r.ResourceID)
}

func jobScope(record preparedPolicyJob) controller.AtomicCommit {
	j := record.Job
	return controller.AtomicCommit{TenantID: j.Scope.TenantID, ResourceID: j.ResourceID, ActorID: j.ActorID,
		ExpectedRevision: j.BaseRevision, Content: j.Candidate, AuthorizationFence: record.Fence}
}

func decodePreparationJob(row *mvccpb.KeyValue, tenant, resource, id string) (preparedPolicyJob, error) {
	var record preparedPolicyJob
	if !durableAuthRecord(row, domain.PolicyPreparationPayloadLimit) || !immutableKV(row) || !validJSONUnicode(row.Value) || json.Unmarshal(row.Value, &record) != nil ||
		!record.Job.Valid() || !validPolicyPreparationScope(jobScope(record)) ||
		record.Job.Scope.TenantID != tenant || record.Job.ResourceID != resource || record.Job.JobID != id {
		return preparedPolicyJob{}, domain.ErrPolicyPreparation
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, row.Value) {
		return preparedPolicyJob{}, domain.ErrPolicyPreparation
	}
	if len(record.Job.DevicePolicy) != 0 {
		if _, err := compiler.DecodeDevicePolicyPreparation(record.Job); err != nil {
			return preparedPolicyJob{}, err
		}
	}
	return record, nil
}

// StartPolicyPreparation stores a candidate, without updating active compiler
// inputs or deployment state. Each resource has at most one outstanding job.
func (s *Store) StartPolicyPreparation(ctx context.Context, r controller.AtomicCommit, operationID string) (PolicyPreparationView, error) {
	return s.startPolicyPreparation(ctx, r, operationID, policyPreparationSpec{})
}

type policyPreparationSpec struct {
	projection json.RawMessage
	change     *domain.DevicePolicyDeploymentChange
	batch      *domain.DevicePolicyDeploymentBatch
	openWrt    *domain.OpenWrtMeshPreparation
	pf         *domain.OPNsenseMeshPreparation
	pins       []clientv3.Cmp
	// superseded is a terminal job which the new attempt replaces.
	superseded *mvccpb.KeyValue
}

func (spec policyPreparationSpec) matches(job domain.PolicyPreparationJob) bool {
	return bytes.Equal(job.DevicePolicy, spec.projection) && reflect.DeepEqual(job.DevicePolicyChange, spec.change) &&
		reflect.DeepEqual(job.DevicePolicyBatch, spec.batch) && reflect.DeepEqual(job.OpenWrtMesh, spec.openWrt) &&
		reflect.DeepEqual(job.OPNsenseMesh, spec.pf)
}

func (s *Store) startPolicyPreparation(ctx context.Context, r controller.AtomicCommit, operationID string, spec policyPreparationSpec) (PolicyPreparationView, error) {
	var empty PolicyPreparationView
	if s == nil || s.writer == nil || !validPolicyPreparationScope(r) || !sandboxNodeID(operationID) ||
		r.ExpectedRevision == math.MaxUint64 || len(r.Content) == 0 || len(r.Content) > controller.MaxCommitIntentBytes {
		return empty, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, r, 0, "")
	prefix := policyPreparationPrefix(keys)
	jobID := encodeKeyParts(r.TenantID, r.ResourceID, r.ActorID, operationID)
	jobKey := prefix + "jobs/" + jobID
	slotKey := prefix + "current"
	reads, err := s.readAuthorizedWorkRanges(ctx, r, keys, nil, []clientv3.Op{clientv3.OpGet(jobKey), clientv3.OpGet(slotKey)})
	if err != nil {
		return empty, err
	}
	if row := oneWorkListRow(reads[0]); row != nil {
		existing, err := decodePreparationJob(row, r.TenantID, r.ResourceID, jobID)
		if err != nil || existing.Job.ActorID != r.ActorID || existing.Job.OperationID != operationID ||
			existing.Job.BaseRevision != r.ExpectedRevision || !bytes.Equal(existing.Job.Candidate, r.Content) || !spec.matches(existing.Job) {
			return empty, controller.ErrIdempotencyConflict
		}
		return s.GetPolicyPreparation(ctx, r, jobID)
	}
	slot := oneWorkListRow(reads[1])
	now := time.Now()
	supersededID := ""
	if spec.superseded != nil {
		supersededID = strings.TrimPrefix(string(spec.superseded.Key), prefix+"jobs/")
	}
	// A superseded job is already terminal, even if its lease still runs.
	if slot != nil && (supersededID == "" || string(slot.Value) != supersededID) {
		id := string(slot.Value)
		if !durableAuthRecord(slot, 64) || !validDigest(id) {
			return empty, controller.ErrOutcomeUnknown
		}
		rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, []clientv3.Cmp{recordCondition(slotKey, slot)}, []clientv3.Op{
			clientv3.OpGet(prefix + "jobs/" + id), clientv3.OpGet(prefix + "results/" + id),
		})
		if err != nil {
			return empty, err
		}
		current, err := decodePreparationJob(oneWorkListRow(rows[0]), r.TenantID, r.ResourceID, id)
		if err != nil {
			return empty, err
		}
		leaseActive := true
		if current.Job.Admission != nil {
			_, _, err := s.policyPreparationSigner(ctx, current.Job.Scope, current.Job.Admission, "")
			if err != nil && !errors.Is(err, domain.ErrNodeEnrollmentDenied) {
				return empty, err
			}
			leaseActive = err == nil
		}
		if leaseActive && current.Job.LiveAt(now) && current.Fence == r.AuthorizationFence {
			if current.Job.ActorID == r.ActorID && current.Job.BaseRevision == r.ExpectedRevision && bytes.Equal(current.Job.Candidate, r.Content) &&
				spec.matches(current.Job) &&
				len(rows[1].Kvs) == 0 {
				return s.GetPolicyPreparation(ctx, r, id)
			}
			if len(rows[1].Kvs) == 0 {
				return empty, ErrPreparationBusy
			}
		}
	}
	inputs, pins, err := s.readCompilationScope(ctx, r, keys, r.ExpectedRevision)
	if err != nil {
		return empty, err
	}
	scope, supported := compiler.PolicyPreparationScope(inputs)
	if !supported || scope.TenantID != r.TenantID {
		return empty, controller.RejectCompilation(compiler.CompileDiagnostic{Code: "unsupported-capability", Details: "resource has no native policy preparation backend"})
	}
	admission, issuerPins, err := s.admitPolicyPreparation(ctx, scope, policyPreparationPlatform(inputs),
		spec.change != nil || spec.batch != nil || spec.openWrt != nil || spec.pf != nil)
	if err != nil {
		return empty, err
	}
	inputRaw, err := json.Marshal(inputs)
	if err != nil {
		return empty, controller.ErrOutcomeUnknown
	}
	job := domain.PolicyPreparationJob{JobID: jobID, Scope: scope, ResourceID: r.ResourceID, ActorID: r.ActorID,
		OperationID: operationID, BaseRevision: r.ExpectedRevision, ExpiresAt: now.Add(2 * time.Minute).UTC().Format(time.RFC3339),
		InputsSHA256: digestBytes(inputRaw), Baseline: inputs, Candidate: r.Content, DevicePolicy: spec.projection, DevicePolicyChange: spec.change,
		DevicePolicyBatch: spec.batch, OpenWrtMesh: spec.openWrt, OPNsenseMesh: spec.pf, Admission: admission}
	if len(job.DevicePolicy) == 0 && !job.IsMesh() {
		refs, err := compiler.OpenWrtDNSPreparationReferences(inputs, r.Content)
		if err != nil {
			return empty, controller.RejectCompilation(err)
		}
		for i, ref := range refs {
			group, guard, err := s.authorizedDNSDomainGroup(ctx, r, ref)
			if err != nil {
				return empty, err
			}
			if i == 0 {
				job.OpenWrtDNSGroup = &group
			} else {
				job.OpenWrtDNSAdditionalGroups = append(job.OpenWrtDNSAdditionalGroups, group)
			}
			pins = append(pins, guard)
		}
		pfRefs, err := compiler.OPNsenseDNSPreparationReferences(inputs, r.Content)
		if err != nil {
			return empty, controller.RejectCompilation(err)
		}
		for _, ref := range pfRefs {
			group, guard, err := s.authorizedDNSDomainGroup(ctx, r, ref)
			if err != nil {
				return empty, err
			}
			job.OPNsenseDNSGroups = append(job.OPNsenseDNSGroups, group)
			pins = append(pins, guard)
		}
	}
	if !job.Valid() {
		return empty, controller.ErrInvalidRequest
	}
	if err := compiler.ValidateNewOPNsenseMeshDNSPreparation(job); err != nil {
		return empty, controller.RejectCompilation(err)
	}
	if _, err := compiler.ResolvePreparationIntent(job); err != nil {
		return empty, controller.RejectCompilation(err)
	}
	value, err := json.Marshal(preparedPolicyJob{Job: job, Fence: r.AuthorizationFence})
	if err != nil || len(value) > domain.PolicyPreparationPayloadLimit {
		return empty, controller.ErrInvalidRequest
	}
	pins = append(pins, s.authConditions(keys, r.AuthorizationFence)...)
	pins = append(pins, spec.pins...)
	pins = append(pins, issuerPins...)
	pins = append(pins, pfFirstMeshPreparationGuards(s.root, scope, job.OPNsenseMesh)...)
	pins = append(pins, recordCondition(slotKey, slot), clientv3.Compare(clientv3.Version(jobKey), "=", 0))
	_, head, err := s.pinPreparationHead(ctx, keys, r, nil)
	if err != nil {
		return empty, err
	}
	writes := []clientv3.Op{clientv3.OpPut(jobKey, string(value)), clientv3.OpPut(slotKey, jobID)}
	if !job.IsMesh() {
		writes = append(writes, clientv3.OpPut(preparationCandidateKey(keys, r.ActorID, r.Content), jobID))
	}
	if old := spec.superseded; old != nil {
		pins = append(pins, recordCondition(string(old.Key), old))
		writes = append(writes, clientv3.OpDelete(string(old.Key)), clientv3.OpDelete(prefix+"results/"+supersededID))
	}
	result, err := s.txn(ctx).If(uniqueDevicePolicyGuards(append(pins, head))...).Then(writes...).Commit()
	if err != nil {
		return empty, fmt.Errorf("%w: %v", controller.ErrOutcomeUnknown, err)
	}
	if !result.Succeeded {
		return empty, controller.ErrRevisionConflict
	}
	return PolicyPreparationView{JobID: jobID, State: "pending", NodeID: scope.NodeID, ExpiresAt: job.ExpiresAt}, nil
}

func (s *Store) GetPolicyPreparation(ctx context.Context, r controller.AtomicCommit, id string) (PolicyPreparationView, error) {
	var empty PolicyPreparationView
	if s == nil || s.writer == nil || !validPolicyPreparationScope(r) || !validDigest(id) {
		return empty, controller.ErrInvalidRequest
	}
	keys := keysFor(s.root, r, 0, "")
	prefix := policyPreparationPrefix(keys)
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, nil, []clientv3.Op{
		clientv3.OpGet(prefix + "jobs/" + id), clientv3.OpGet(prefix + "results/" + id), clientv3.OpGet(keys.current), clientv3.OpGet(inputsKey(keys)),
	})
	if err != nil {
		return empty, err
	}
	row := oneWorkListRow(rows[0])
	if row == nil {
		return empty, ErrPreparationNotFound
	}
	record, err := decodePreparationJob(row, r.TenantID, r.ResourceID, id)
	if err != nil {
		return empty, err
	}
	j := record.Job
	if j.ActorID != r.ActorID {
		return empty, ErrPreparationNotFound
	}
	view := PolicyPreparationView{JobID: id, State: "pending", NodeID: j.Scope.NodeID, ExpiresAt: j.ExpiresAt}
	current, err := readCurrent(oneWorkListRow(rows[2]))
	if err != nil {
		return empty, err
	}
	base := oneWorkListRow(rows[3])
	if !j.LiveAt(time.Now()) || record.Fence != r.AuthorizationFence || current.Revision != j.BaseRevision ||
		base == nil || digestBytes(base.Value) != j.InputsSHA256 {
		view.State = "expired"
		return view, nil
	}
	signer, issuerPins, err := s.policyPreparationSigner(ctx, j.Scope, j.Admission, "")
	if errors.Is(err, domain.ErrNodeEnrollmentDenied) && j.Admission != nil {
		view.State = "expired"
		return view, nil
	}
	if err != nil {
		return empty, err
	}
	if len(issuerPins) > 0 {
		pins := append(issuerPins, recordCondition(string(row.Key), row), recordCondition(keys.current, oneWorkListRow(rows[2])),
			recordCondition(inputsKey(keys), base), recordCondition(prefix+"results/"+id, oneWorkListRow(rows[1])))
		if _, err := s.readAuthorizedWorkRanges(ctx, r, keys, pins, nil); err != nil {
			return empty, err
		}
	}
	if result := oneWorkListRow(rows[1]); result != nil {
		proof, err := verifyPreparationResult(j, result, signer)
		if err != nil {
			return empty, err
		}
		view.State = "ready"
		if proof.Result.FailureCode != "" {
			view.State, view.FailureCode = "failed", proof.Result.FailureCode
			view.FailureSummary = proof.Result.FailureSummary
		}
	}
	return view, nil
}

func verifyPreparationResult(job domain.PolicyPreparationJob, row *mvccpb.KeyValue, signer domain.NodeRecoverySigner) (domain.SignedPolicyPreparationResult, error) {
	var proof domain.SignedPolicyPreparationResult
	if !durableAuthRecord(row, domain.PolicyPreparationPayloadLimit) || !immutableKV(row) || decode(row.Value, &proof) != nil ||
		!verifyPreparationSignature(job, proof, signer) {
		return domain.SignedPolicyPreparationResult{}, domain.ErrPolicyPreparation
	}
	return proof, nil
}

func verifyPreparationSignature(job domain.PolicyPreparationJob, proof domain.SignedPolicyPreparationResult, signer domain.NodeRecoverySigner) bool {
	publicKey, err := base64.RawURLEncoding.DecodeString(signer.PublicKey)
	return signer.Scope == job.Scope && err == nil && proof.Verify(job, publicKey)
}

func (s *Store) pinPreparationHead(ctx context.Context, keys commitKeys, r controller.AtomicCommit, extra []clientv3.Cmp) (*mvccpb.KeyValue, clientv3.Cmp, error) {
	rows, err := s.readAuthorizedWorkRanges(ctx, r, keys, extra, []clientv3.Op{clientv3.OpGet(keys.current)})
	if err != nil {
		return nil, clientv3.Cmp{}, err
	}
	head := oneWorkListRow(rows[0])
	current, err := readCurrent(head)
	if err != nil || current.Revision != r.ExpectedRevision {
		return nil, clientv3.Cmp{}, controller.ErrRevisionConflict
	}
	return head, recordCondition(keys.current, head), nil
}
