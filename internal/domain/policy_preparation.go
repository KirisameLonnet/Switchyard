package domain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"
)

const PolicyPreparationPayloadLimit = 512 << 10
const PolicyPreparationCapabilityLimit = 192 << 10

type PolicyPreparationJob struct {
	JobID                      string                        `json:"jobId"`
	Scope                      NodeRecoveryScope             `json:"scope"`
	ResourceID                 string                        `json:"resourceId"`
	ActorID                    string                        `json:"actorId"`
	OperationID                string                        `json:"operationId"`
	BaseRevision               uint64                        `json:"baseRevision"`
	ExpiresAt                  string                        `json:"expiresAt"`
	InputsSHA256               string                        `json:"inputsSha256"`
	Candidate                  []byte                        `json:"candidate"`
	Baseline                   CompilationInputs             `json:"baseline"`
	OpenWrtDNSGroup            *DNSDomainGroup               `json:"openWrtDnsGroup,omitempty"`
	OpenWrtDNSAdditionalGroups []DNSDomainGroup              `json:"openWrtDnsAdditionalGroups,omitempty"`
	OPNsenseDNSGroups          []DNSDomainGroup              `json:"opnsenseDnsGroups,omitempty"`
	DevicePolicy               json.RawMessage               `json:"devicePolicy,omitempty"`
	DevicePolicyChange         *DevicePolicyDeploymentChange `json:"devicePolicyChange,omitempty"`
	DevicePolicyBatch          *DevicePolicyDeploymentBatch  `json:"devicePolicyBatch,omitempty"`
	OpenWrtMesh                *OpenWrtMeshPreparation       `json:"openWrtMesh,omitempty"`
	OPNsenseMesh               *OPNsenseMeshPreparation      `json:"opnsenseMesh,omitempty"`
	Admission                  *PolicyPreparationAdmission   `json:"admission,omitempty"`
}

func (job PolicyPreparationJob) IsMesh() bool {
	return job.OpenWrtMesh != nil || job.OPNsenseMesh != nil
}

func (job PolicyPreparationJob) DevicePolicyDeployment() (DevicePolicyDeploymentBatch, bool) {
	if job.DevicePolicyBatch != nil {
		return *job.DevicePolicyBatch, job.DevicePolicyChange == nil
	}
	if job.DevicePolicyChange != nil {
		return job.DevicePolicyChange.Batch(), true
	}
	return DevicePolicyDeploymentBatch{}, false
}

type PolicyPreparationResult struct {
	JobID        string            `json:"jobId"`
	Scope        NodeRecoveryScope `json:"scope"`
	ResourceID   string            `json:"resourceId"`
	JobSHA256    string            `json:"jobSha256"`
	Capabilities []byte            `json:"capabilities,omitempty"`
	FailureCode  string            `json:"failureCode,omitempty"`
}

type SignedPolicyPreparationResult struct {
	Result    PolicyPreparationResult `json:"result"`
	Signature string                  `json:"signature"`
}

var ErrPolicyPreparation = errors.New("invalid native policy preparation")

func (job PolicyPreparationJob) LiveAt(now time.Time) bool {
	expires, err := time.Parse(time.RFC3339, job.ExpiresAt)
	return err == nil && now.Before(expires)
}

func (job PolicyPreparationJob) Valid() bool {
	batch, hasDevicePolicy := job.DevicePolicyDeployment()
	var meshBase uint64
	if job.OPNsenseMesh != nil {
		meshBase = job.OPNsenseMesh.LocalRevision()
	} else if job.OpenWrtMesh != nil && job.OpenWrtMesh.LocalNeutral != nil {
		meshBase = job.OpenWrtMesh.LocalNeutral.Installation.Permit.TargetRevision
	}
	if job.DevicePolicyChange != nil && job.DevicePolicyBatch != nil ||
		len(job.OpenWrtDNSAdditionalGroups) >= DNSRuntimeGroupLimit ||
		len(job.OpenWrtDNSAdditionalGroups) != 0 && job.OpenWrtDNSGroup == nil ||
		job.OpenWrtDNSGroup != nil && (hasDevicePolicy || len(job.DevicePolicy) != 0) ||
		len(job.OPNsenseDNSGroups) > DNSRuntimeGroupLimit ||
		len(job.OPNsenseDNSGroups) != 0 && (job.OpenWrtDNSGroup != nil || hasDevicePolicy || len(job.DevicePolicy) != 0) ||
		hasDevicePolicy && (!batch.Valid() || batch.Scope != job.Scope || len(job.DevicePolicy) == 0) ||
		job.Admission != nil && (!(hasDevicePolicy || job.IsMesh()) || !job.Admission.ValidFor(job.Scope)) ||
		job.IsMesh() && (job.BaseRevision != meshBase || hasDevicePolicy || len(job.DevicePolicy) != 0 ||
			job.OpenWrtDNSGroup != nil || len(job.OPNsenseDNSGroups) != 0 || job.Admission == nil ||
			job.ResourceID != EnrolledPolicyTargetResourceID(job.Scope) || job.OpenWrtMesh != nil && job.OPNsenseMesh != nil) ||
		job.OpenWrtMesh != nil && (!job.OpenWrtMesh.Valid() || job.Admission.Platform != NodeEnrollmentOpenWrt ||
			job.OpenWrtMesh.LocalNeutral != nil && job.OpenWrtMesh.LocalNeutral.Installation.Scope() != job.Scope ||
			job.OpenWrtMesh.Predecessor != nil && job.OpenWrtMesh.Predecessor.Receipt.Permit.Target.Scope != job.Scope) ||
		job.OPNsenseMesh != nil && (!job.OPNsenseMesh.ValidFor(job.Scope) || job.Admission.Platform != NodeEnrollmentOPNsense) {
		return false
	}
	return proofDigest(job.JobID) && inventoryID(job.Scope.TenantID) && inventoryID(job.Scope.NodeID) &&
		inventoryID(job.Scope.NamespaceID) && inventoryID(job.ResourceID) && inventoryID(job.ActorID) &&
		inventoryID(job.OperationID) && job.BaseRevision != math.MaxUint64 && proofDigest(job.InputsSHA256) &&
		len(job.Candidate) > 0 && len(job.Candidate) <= PolicyPreparationPayloadLimit &&
		len(job.DevicePolicy) <= PolicyPreparationPayloadLimit &&
		job.Baseline.TenantID == job.Scope.TenantID && job.Baseline.ResourceID == job.ResourceID &&
		job.Baseline.Generation > 0 && !job.Baseline.RoleBindingRemovalOnly && job.Baseline.RoleBinding == nil
}

func (r PolicyPreparationResult) matches(job PolicyPreparationJob) bool {
	if r.JobID != job.JobID || r.Scope != job.Scope || r.ResourceID != job.ResourceID {
		return false
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(raw)
	if r.JobSHA256 != hex.EncodeToString(sum[:]) {
		return false
	}
	switch r.FailureCode {
	case "":
		return len(r.Capabilities) > 0 && len(r.Capabilities) <= PolicyPreparationCapabilityLimit
	case "invalid-intent", "unsupported-capability", "native-preflight-failed":
		return len(r.Capabilities) == 0
	case PolicyPreparationOpenWrtForwarding:
		return job.OpenWrtMesh != nil && len(r.Capabilities) == 0
	case PolicyPreparationOpenWrtSourceOccupied:
		return job.OpenWrtMesh != nil && job.OpenWrtMesh.LocalSources != 0 && !job.OpenWrtMesh.RetireTerminal && len(r.Capabilities) == 0
	default:
		return false
	}
}

func SignPolicyPreparationResult(job PolicyPreparationJob, capabilities []byte, failureCode string, key ed25519.PrivateKey) (SignedPolicyPreparationResult, error) {
	var proof SignedPolicyPreparationResult
	if !job.Valid() || len(key) != ed25519.PrivateKeySize {
		return proof, ErrPolicyPreparation
	}
	raw, _ := json.Marshal(job)
	sum := sha256.Sum256(raw)
	result := PolicyPreparationResult{JobID: job.JobID, Scope: job.Scope, ResourceID: job.ResourceID,
		JobSHA256: hex.EncodeToString(sum[:]), Capabilities: capabilities, FailureCode: failureCode}
	if !result.matches(job) {
		return proof, ErrPolicyPreparation
	}
	proof.Result = result
	proof.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, preparationMessage(result)))
	return proof, nil
}

func (proof SignedPolicyPreparationResult) Verify(job PolicyPreparationJob, key ed25519.PublicKey) bool {
	if !job.Valid() || len(key) != ed25519.PublicKeySize || !proof.Result.matches(job) {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(proof.Signature)
	return err == nil && ed25519.Verify(key, preparationMessage(proof.Result), signature)
}

func preparationMessage(result PolicyPreparationResult) []byte {
	body, _ := json.Marshal(result)
	return append([]byte("switchyard.policy-preparation-result.v1\x00"), body...)
}
