package compiler

import (
	"bytes"
	"encoding/json"
	"io"

	"switchyard/internal/domain"
)

// VerifyLinuxBlockArtifact checks canonical fields and the independently
// supplied plan identity before selecting the exact node program.
func VerifyLinuxBlockArtifact(raw []byte, tenant, node, namespace, expectedHash string) (domain.LinuxBlockProgram, error) {
	empty := domain.LinuxBlockProgram{}
	var candidate LinuxBlockCompilation
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&candidate) != nil || decoder.Decode(new(any)) != io.EOF {
		return empty, ErrInvalidPlan
	}
	// Re-encoding rejects duplicate or aliased fields that encoding/json
	// would otherwise collapse.
	canonical, err := json.Marshal(candidate)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return empty, ErrInvalidPlan
	}
	return VerifyLinuxBlockProgram(tenant, node, namespace, expectedHash, candidate)
}
