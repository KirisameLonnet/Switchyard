package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"

	"switchyard/internal/domain"
)

const ObjectLibraryReleaseSchema = "switchyard.object-library-release.v1"
const ObjectLibraryReleaseCompiler = "switchyard.object-library.release.v1"
const ConfigurationOnlyEffect = "configuration-only-no-native-change"

type ObjectLibraryBaseline struct {
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`
	Content  []byte `json:"content"`
}

// The original candidate and baseline remain pinned alongside the resolved
// groups. This artifact is configuration only and contains no native plan.
type ObjectLibraryCompilation struct {
	SchemaVersion   string                 `json:"schemaVersion"`
	CompilerVersion string                 `json:"compilerVersion"`
	ResourceID      string                 `json:"resourceId"`
	Revision        uint64                 `json:"revision"`
	CandidateJSON   []byte                 `json:"candidateJson"`
	Baseline        *ObjectLibraryBaseline `json:"baseline,omitempty"`
	Source          *domain.Snapshot       `json:"source,omitempty"`
	Resolved        ResolvedObjectLibrary  `json:"resolved"`
	Effect          string                 `json:"effect"`
	PlanHash        string                 `json:"planHash"`
}

func objectLibraryDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// CompileObjectLibraryRelease is pure. The publishing transaction must pin
// the actual current revision, source history and active authorization; the
// self-consistent artifact does not establish their provenance or freshness.
func CompileObjectLibraryRelease(tenant, resource string, revision uint64, candidate []byte, baseline *ObjectLibraryBaseline, source *domain.Snapshot) ([]byte, string, error) {
	if revision == 0 || (baseline == nil) != (revision == 1) {
		return nil, "", domain.ErrObjectLibrary
	}
	candidate = bytes.Clone(candidate)
	library, err := ParseObjectLibraryIntent(tenant, candidate)
	if err != nil || resource != domain.ObjectLibraryResourceID(tenant, library.LibraryID) {
		return nil, "", domain.ErrObjectLibrary
	}
	if baseline != nil {
		copy := *baseline
		copy.Content = bytes.Clone(copy.Content)
		baseline = &copy
		previous, err := ParseObjectLibraryIntent(tenant, baseline.Content)
		if err != nil || previous.LibraryID != library.LibraryID || baseline.Revision != revision-1 || baseline.Digest != objectLibraryDigest(baseline.Content) {
			return nil, "", domain.ErrObjectLibrary
		}
	}
	if source != nil {
		copy := *source
		copy.Content = bytes.Clone(copy.Content)
		source = &copy
	}
	resolved, err := ResolveObjectLibrary(library, source)
	if err != nil {
		return nil, "", err
	}
	result := ObjectLibraryCompilation{SchemaVersion: ObjectLibraryReleaseSchema, CompilerVersion: ObjectLibraryReleaseCompiler, ResourceID: resource,
		Revision: revision, CandidateJSON: candidate, Baseline: baseline, Source: source, Resolved: resolved, Effect: ConfigurationOnlyEffect}
	preimage, err := json.Marshal(result)
	if err != nil {
		return nil, "", domain.ErrObjectLibrary
	}
	result.PlanHash = objectLibraryDigest(append([]byte("switchyard/object-library-plan/v1\x00"), preimage...))
	raw, err := json.Marshal(result)
	if err != nil || len(raw) > maxPlanIRBytes {
		return nil, "", domain.ErrObjectLibrary
	}
	return raw, result.PlanHash, nil
}

// Verification requires the separately authorized hash and exact scope. A
// configuration artifact cannot be used as a native installation permit.
func VerifyObjectLibraryRelease(raw []byte, tenant, resource, expectedHash string) (ObjectLibraryCompilation, error) {
	var result ObjectLibraryCompilation
	if len(raw) == 0 || len(raw) > maxPlanIRBytes || !validPathDigest(expectedHash) || !decodeCanonicalArtifact(raw, &result) || result.PlanHash != expectedHash || result.SchemaVersion != ObjectLibraryReleaseSchema || result.CompilerVersion != ObjectLibraryReleaseCompiler || result.Effect != ConfigurationOnlyEffect || result.ResourceID != resource {
		return ObjectLibraryCompilation{}, ErrInvalidPlan
	}
	rebuilt, hash, err := CompileObjectLibraryRelease(tenant, resource, result.Revision, result.CandidateJSON, result.Baseline, result.Source)
	if err != nil || hash != expectedHash || !bytes.Equal(raw, rebuilt) {
		return ObjectLibraryCompilation{}, ErrInvalidPlan
	}
	return result, nil
}

func (c ObjectLibraryCompilation) Reference() domain.ObjectLibraryReference {
	return domain.ObjectLibraryReference{TenantID: c.Resolved.Library.TenantID, LibraryID: c.Resolved.Library.LibraryID, Revision: c.Revision, Digest: objectLibraryDigest(c.CandidateJSON)}
}

func ObjectLibrarySnapshotVersion(reference domain.ObjectLibraryReference) string {
	return domain.ObjectLibraryResourceID(reference.TenantID, reference.LibraryID) + "." + strconv.FormatUint(reference.Revision, 10)
}

func ObjectLibrarySourcesSnapshotVersion(resource string, generation uint64) string {
	return "library-sources-" + objectLibraryDigest([]byte(resource)) + "." + strconv.FormatUint(generation, 10)
}
