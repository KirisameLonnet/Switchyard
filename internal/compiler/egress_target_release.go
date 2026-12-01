package compiler

import (
	"bytes"
	"encoding/json"
	"reflect"

	"switchyard/internal/domain"
)

const EgressTargetReleaseSchema = "switchyard.egress-target-release.v1"
const EgressTargetReleaseCompiler = "switchyard.egress-target.release.v1"

type EgressTargetBaseline struct {
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
	Content  []byte `json:"content"`
}

type EgressTargetCompilation struct {
	SchemaVersion   string                      `json:"schemaVersion"`
	CompilerVersion string                      `json:"compilerVersion"`
	ResourceID      string                      `json:"resourceId"`
	Revision        uint64                      `json:"revision"`
	CandidateJSON   []byte                      `json:"candidateJson"`
	Baseline        *EgressTargetBaseline       `json:"baseline,omitempty"`
	Resolved        domain.ResolvedEgressTarget `json:"resolved"`
	Effect          string                      `json:"effect"`
	PlanHash        string                      `json:"planHash"`
}

func egressTargetBaseline(tenant, egress string, revision uint64, baseline *EgressTargetBaseline) (*EgressTargetBaseline, error) {
	if revision == 0 || (baseline == nil) != (revision == 1) {
		return nil, domain.ErrEgressTarget
	}
	if baseline == nil {
		return nil, nil
	}
	copy := *baseline
	copy.Content = bytes.Clone(copy.Content)
	previous, err := ParseEgressTargetIntent(tenant, copy.Content)
	if err != nil || previous.EgressID != egress || copy.Revision != revision-1 || copy.Digest != objectLibraryDigest(copy.Content) {
		return nil, domain.ErrEgressTarget
	}
	return &copy, nil
}

func encodeEgressTargetRelease(result EgressTargetCompilation) ([]byte, string, error) {
	result.PlanHash = ""
	preimage, err := json.Marshal(result)
	if err != nil {
		return nil, "", domain.ErrEgressTarget
	}
	result.PlanHash = objectLibraryDigest(append([]byte("switchyard/egress-target-plan/v1\x00"), preimage...))
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > maxPlanIRBytes {
		return nil, "", domain.ErrEgressTarget
	}
	return raw, result.PlanHash, nil
}

// Only the selected, validated projection is included. Source membership and
// live identity/freshness are established by the publishing authority, which
// must pin actual source histories and signed observations in its transaction.
// No native routing plan or execution permission is emitted.
func CompileEgressTargetRelease(tenant, resource string, revision uint64, candidate []byte, baseline *EgressTargetBaseline, facts domain.EgressInterfaceFacts, input domain.CompilationInputs) ([]byte, string, error) {
	candidate = bytes.Clone(candidate)
	intent, err := ParseEgressTargetIntent(tenant, candidate)
	if err != nil || resource != domain.EgressTargetResourceID(tenant, intent.EgressID) {
		return nil, "", domain.ErrEgressTarget
	}
	baseline, err = egressTargetBaseline(tenant, intent.EgressID, revision, baseline)
	if err != nil {
		return nil, "", err
	}
	resolved, err := ResolveEgressTarget(intent, facts, input)
	if err != nil {
		return nil, "", err
	}
	return encodeEgressTargetRelease(EgressTargetCompilation{SchemaVersion: EgressTargetReleaseSchema, CompilerVersion: EgressTargetReleaseCompiler, ResourceID: resource, Revision: revision, CandidateJSON: candidate, Baseline: baseline, Resolved: resolved, Effect: ConfigurationOnlyEffect})
}

// A separately authorized hash is required. This verifies the frozen target
// definition and its internal projection, not a proof of live reachability or
// membership in source bytes that the artifact intentionally does not expose.
func VerifyEgressTargetRelease(raw []byte, tenant, resource, expectedHash string) (EgressTargetCompilation, error) {
	var result EgressTargetCompilation
	if len(raw) == 0 || len(raw) > maxPlanIRBytes || !validPathDigest(expectedHash) || !decodeCanonicalArtifact(raw, &result) || result.SchemaVersion != EgressTargetReleaseSchema || result.CompilerVersion != EgressTargetReleaseCompiler || result.ResourceID != resource || result.Effect != ConfigurationOnlyEffect || result.PlanHash != expectedHash {
		return EgressTargetCompilation{}, ErrInvalidPlan
	}
	intent, err := ParseEgressTargetIntent(tenant, result.CandidateJSON)
	if err != nil || resource != domain.EgressTargetResourceID(tenant, intent.EgressID) || !reflect.DeepEqual(intent, result.Resolved.Intent) {
		return EgressTargetCompilation{}, ErrInvalidPlan
	}
	baseline, err := egressTargetBaseline(tenant, intent.EgressID, result.Revision, result.Baseline)
	if err != nil || !reflect.DeepEqual(baseline, result.Baseline) {
		return EgressTargetCompilation{}, ErrInvalidPlan
	}
	facts, err := result.Resolved.Interface.Canonical()
	if err != nil || !reflect.DeepEqual(facts, result.Resolved.Interface) || facts.Reference != intent.Interface || facts.ConfirmationRevision != intent.ConfirmationRevision || len(result.Resolved.Endpoints) != len(intent.Targets) {
		return EgressTargetCompilation{}, ErrInvalidPlan
	}
	for index, endpoint := range result.Resolved.Endpoints {
		if endpoint.Reference != intent.Targets[index] || checkEgressEndpoint(facts, endpoint) != nil {
			return EgressTargetCompilation{}, ErrInvalidPlan
		}
	}
	rebuilt, hash, err := encodeEgressTargetRelease(result)
	if err != nil || hash != expectedHash || !bytes.Equal(rebuilt, raw) {
		return EgressTargetCompilation{}, ErrInvalidPlan
	}
	return result, nil
}

func (c EgressTargetCompilation) Reference() domain.EgressTargetReference {
	return domain.EgressTargetReference{TenantID: c.Resolved.Intent.TenantID, EgressID: c.Resolved.Intent.EgressID, Revision: c.Revision, Digest: objectLibraryDigest(c.CandidateJSON)}
}
