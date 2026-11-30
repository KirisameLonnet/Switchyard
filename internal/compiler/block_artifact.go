package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"

	"switchyard/internal/domain"
)

const linuxBlockNodeArtifactSchema = "switchyard.linux-block-node.v1"

type linuxBlockNodeArtifact struct {
	SchemaVersion string                  `json:"schemaVersion"`
	Inputs        domain.SnapshotManifest `json:"inputs"`
	IRDigest      string                  `json:"irSha256"`
	Steps         []domain.NativePlanStep `json:"steps"`
	Plan          LinuxBlockNativePlan    `json:"plan"`
}

// VerifyLinuxBlockArtifact checks canonical fields and the independently
// supplied plan identity before selecting the exact node program.
func VerifyLinuxBlockArtifact(raw []byte, tenant, node, namespace, expectedHash string) (domain.LinuxBlockProgram, error) {
	empty := domain.LinuxBlockProgram{}
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if json.Unmarshal(raw, &header) != nil {
		return empty, ErrInvalidPlan
	}
	if header.SchemaVersion == linuxBlockNodeArtifactSchema {
		return VerifyScopedLinuxBlockArtifact(raw, tenant, node, namespace, expectedHash)
	}
	var candidate LinuxBlockCompilation
	if !decodeCanonicalArtifact(raw, &candidate) {
		return empty, ErrInvalidPlan
	}
	return VerifyLinuxBlockProgram(tenant, node, namespace, expectedHash, candidate)
}

// ProjectLinuxBlockArtifact verifies the complete release before emitting only
// one native program and its proof of inclusion in the authorized PlanHash.
func ProjectLinuxBlockArtifact(raw []byte, tenant, node, namespace, expectedHash string) ([]byte, error) {
	var release LinuxBlockCompilation
	if !decodeCanonicalArtifact(raw, &release) {
		return nil, ErrInvalidPlan
	}
	program, err := VerifyLinuxBlockProgram(tenant, node, namespace, expectedHash, release)
	if err != nil {
		return nil, err
	}
	ir, err := json.Marshal(release.IR)
	if err != nil {
		return nil, ErrInvalidPlan
	}
	batch, err := RenderLinuxBlockNFT(program)
	if err != nil {
		return nil, ErrInvalidPlan
	}
	digest := sha256.Sum256(ir)
	return json.Marshal(linuxBlockNodeArtifact{SchemaVersion: linuxBlockNodeArtifactSchema, Inputs: release.Inputs,
		IRDigest: hex.EncodeToString(digest[:]), Steps: release.Steps, Plan: LinuxBlockNativePlan{Program: program, NFTBatch: batch}})
}

// VerifyScopedLinuxBlockArtifact requires a single scoped program with its
// PlanHash proof and rejects a full multi-node release.
func VerifyScopedLinuxBlockArtifact(raw []byte, tenant, node, namespace, expectedHash string) (domain.LinuxBlockProgram, error) {
	empty := domain.LinuxBlockProgram{}
	var artifact linuxBlockNodeArtifact
	if !decodeCanonicalArtifact(raw, &artifact) || artifact.SchemaVersion != linuxBlockNodeArtifactSchema {
		return empty, ErrInvalidPlan
	}
	program := artifact.Plan.Program
	if program.NodeID != node || program.NetworkNamespaceID != namespace ||
		(program.Scope != nil) != (artifact.Inputs.CompilerVersion == LinuxScopedBlockReleaseCompiler) {
		return empty, ErrInvalidPlan
	}
	identity, err := bindNativePlanDigest(tenant, artifact.Inputs, artifact.IRDigest, artifact.Steps)
	if err != nil || identity.Hash != expectedHash || !sameNativeSteps(identity.Steps, artifact.Steps) {
		return empty, ErrInvalidPlan
	}
	step, err := checkedLinuxBlockStep(artifact.Plan)
	if err != nil || !slices.ContainsFunc(identity.Steps, func(candidate domain.NativePlanStep) bool { return sameNativeStep(candidate, step) }) {
		return empty, ErrInvalidPlan
	}
	return program, nil
}

func decodeCanonicalArtifact(raw []byte, dest any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(dest) != nil || decoder.Decode(new(any)) != io.EOF {
		return false
	}
	// Re-encoding rejects duplicate or aliased fields that encoding/json
	// would otherwise collapse.
	canonical, err := json.Marshal(dest)
	var compact bytes.Buffer
	return err == nil && json.Compact(&compact, raw) == nil && bytes.Equal(canonical, compact.Bytes())
}
