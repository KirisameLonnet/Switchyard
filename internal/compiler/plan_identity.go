package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"switchyard/internal/domain"
)

const (
	planIdentityVersion = "switchyard.native-plan.v1"
	maxPlanSteps        = 4096
	maxStepDependencies = 128
	maxPlanIRBytes      = 4 << 20
)

var ErrInvalidPlan = errors.New("invalid native plan")

func sameNativeStep(a, b domain.NativePlanStep) bool {
	return a.ID == b.ID && a.NodeID == b.NodeID && a.Stage == b.Stage && a.ArtifactDigest == b.ArtifactDigest &&
		slices.Equal(a.Prerequisites, b.Prerequisites)
}

func sameNativeSteps(expected, supplied []domain.NativePlanStep) bool {
	return slices.EqualFunc(expected, supplied, sameNativeStep)
}

// BindNativePlan orders a compiled plan and binds it to the exact frozen
// inputs, normalized IR bytes and native artifact digests. The backend must
// already have validated the semantics, path and capability evidence.
func BindNativePlan(tenant string, manifest domain.SnapshotManifest, normalizedIR []byte, steps []domain.NativePlanStep) (domain.NativePlanIdentity, error) {
	if len(normalizedIR) == 0 || len(normalizedIR) > maxPlanIRBytes {
		return domain.NativePlanIdentity{}, ErrInvalidPlan
	}
	irSum := sha256.Sum256(normalizedIR)
	return bindNativePlanDigest(tenant, manifest, hex.EncodeToString(irSum[:]), steps)
}

func bindNativePlanDigest(tenant string, manifest domain.SnapshotManifest, irDigest string, steps []domain.NativePlanStep) (domain.NativePlanIdentity, error) {
	if !validPlanID(tenant) || !validPathDigest(irDigest) {
		return domain.NativePlanIdentity{}, ErrInvalidPlan
	}
	canonicalInputs, err := canonicalPlanInputs(manifest)
	if err != nil {
		return domain.NativePlanIdentity{}, err
	}
	ordered, err := orderNativeSteps(steps)
	if err != nil {
		return domain.NativePlanIdentity{}, err
	}
	encoded, err := json.Marshal(struct {
		Version  string                  `json:"schemaVersion"`
		Tenant   string                  `json:"tenantId"`
		Inputs   domain.SnapshotManifest `json:"inputs"`
		IRDigest string                  `json:"irSha256"`
		Steps    []domain.NativePlanStep `json:"steps"`
	}{planIdentityVersion, tenant, canonicalInputs, irDigest, ordered})
	if err != nil {
		return domain.NativePlanIdentity{}, ErrInvalidPlan
	}
	return domain.NativePlanIdentity{Hash: nativePlanHash(encoded), Canonical: encoded, Steps: ordered}, nil
}

func nativePlanHash(data []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(planIdentityVersion + "\x00"))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func canonicalPlanInputs(manifest domain.SnapshotManifest) (domain.SnapshotManifest, error) {
	kinds := [...]domain.SnapshotKind{domain.SnapshotIntent, domain.SnapshotInventory, domain.SnapshotCapabilities, domain.SnapshotSources}
	if !validPlanID(manifest.CompilerVersion) || len(manifest.Snapshots) != len(kinds) {
		return domain.SnapshotManifest{}, ErrInvalidPlan
	}
	result := domain.SnapshotManifest{CompilerVersion: manifest.CompilerVersion, Snapshots: make([]domain.SnapshotRef, len(kinds))}
	for _, ref := range manifest.Snapshots {
		i := slices.Index(kinds[:], ref.Kind)
		if i < 0 || result.Snapshots[i].Kind != "" || !validPlanID(ref.Version) || !validPathDigest(ref.Digest) {
			return domain.SnapshotManifest{}, ErrInvalidPlan
		}
		result.Snapshots[i] = ref
	}
	return result, nil
}

func orderNativeSteps(input []domain.NativePlanStep) ([]domain.NativePlanStep, error) {
	if len(input) == 0 || len(input) > maxPlanSteps {
		return nil, ErrInvalidPlan
	}
	steps := slices.Clone(input)
	sort.Slice(steps, func(i, j int) bool { return steps[i].ID < steps[j].ID })
	byID := make(map[string]int, len(steps))
	stage := make([]int, len(steps))
	for i := range steps {
		step := &steps[i]
		if !validPlanID(step.ID) || !validPlanID(step.NodeID) || !validPathDigest(step.ArtifactDigest) ||
			i > 0 && steps[i-1].ID == step.ID || len(step.Prerequisites) > maxStepDependencies {
			return nil, fmt.Errorf("%w: malformed or duplicate step %q", ErrInvalidPlan, step.ID)
		}
		stage[i] = nativeStageOrder(step.Stage)
		if stage[i] < 0 {
			return nil, fmt.Errorf("%w: unrecognized stage on step %q", ErrInvalidPlan, step.ID)
		}
		byID[step.ID] = i
		step.Prerequisites = append([]string{}, step.Prerequisites...)
		sort.Strings(step.Prerequisites)
	}

	waiting := make([]int, len(steps))
	dependents := make([][]int, len(steps))
	for i, step := range steps {
		for n, previousID := range step.Prerequisites {
			previous, exists := byID[previousID]
			if !exists || previous == i || stage[previous] > stage[i] || n > 0 && step.Prerequisites[n-1] == previousID {
				return nil, fmt.Errorf("%w: invalid prerequisite %q on step %q", ErrInvalidPlan, previousID, step.ID)
			}
			dependents[previous] = append(dependents[previous], i)
			waiting[i]++
		}
	}
	available := make([]int, 0, len(steps))
	for i, count := range waiting {
		if count == 0 {
			available = append(available, i)
		}
	}
	ordered := make([]domain.NativePlanStep, 0, len(steps))
	confirmed := make([]stageSet, len(steps))
	for next := 0; next < len(available); next++ {
		i := available[next]
		step := steps[i]
		if !satisfiesStages(step.Stage, confirmed[i]) {
			return nil, fmt.Errorf("%w: step %q is missing required preparation or drain dependencies", ErrInvalidPlan, step.ID)
		}
		ordered = append(ordered, steps[i])
		for _, later := range dependents[i] {
			confirmed[later] |= confirmed[i] | stageBit(step.Stage)
			waiting[later]--
			if waiting[later] == 0 {
				available = append(available, later)
			}
		}
	}
	if len(ordered) != len(steps) {
		return nil, fmt.Errorf("%w: cyclic operation dependencies", ErrInvalidPlan)
	}
	return ordered, nil
}

func nativeStageOrder(stage domain.NativeStage) int {
	switch stage {
	case domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress:
		return 0
	case domain.ActivateIngress, domain.UnmanageIngress:
		return 1
	case domain.WaitForConnections:
		return 2
	case domain.CleanupOldResources:
		return 3
	default:
		return -1
	}
}

type stageSet uint8

func stageBit(stage domain.NativeStage) stageSet {
	stages := [...]domain.NativeStage{domain.PrepareEgress, domain.PrepareReturn, domain.ProtectIngress,
		domain.ActivateIngress, domain.WaitForConnections, domain.CleanupOldResources, domain.UnmanageIngress}
	return 1 << slices.Index(stages[:], stage)
}

func satisfiesStages(stage domain.NativeStage, confirmed stageSet) bool {
	switch stage {
	case domain.ActivateIngress:
		required := stageBit(domain.PrepareEgress) | stageBit(domain.PrepareReturn) | stageBit(domain.ProtectIngress)
		return confirmed&required == required
	case domain.CleanupOldResources:
		return confirmed&stageBit(domain.WaitForConnections) != 0
	default:
		return true
	}
}

func validPlanID(id string) bool {
	return len(id) > 0 && len(id) <= 256 && utf8.ValidString(id) &&
		strings.TrimSpace(id) == id && !strings.ContainsFunc(id, unicode.IsControl)
}
