package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"switchyard/internal/domain"
)

// BuildSnapshotManifest verifies that the four required snapshot categories
// each have a version and a lowercase SHA-256 matching the supplied bytes.
// It returns references in a fixed category order and retains no content.
// Digest verification does not establish provenance, freshness, correctness
// of the snapshot contents, or suitability for installation.
func BuildSnapshotManifest(compilerVersion string, snapshots []domain.Snapshot) (domain.SnapshotManifest, error) {
	if strings.TrimSpace(compilerVersion) == "" {
		return domain.SnapshotManifest{}, fmt.Errorf("compiler version is required")
	}

	kinds := []domain.SnapshotKind{
		domain.SnapshotIntent, domain.SnapshotInventory,
		domain.SnapshotCapabilities, domain.SnapshotSources,
	}
	byKind := make(map[domain.SnapshotKind]domain.Snapshot, len(kinds))
	counts := make(map[domain.SnapshotKind]int, len(kinds))
	var firstUnknown string
	hasUnknown := false
	for _, snapshot := range snapshots {
		switch snapshot.Kind {
		case domain.SnapshotIntent, domain.SnapshotInventory, domain.SnapshotCapabilities, domain.SnapshotSources:
			counts[snapshot.Kind]++
			byKind[snapshot.Kind] = snapshot
		default:
			kind := string(snapshot.Kind)
			if !hasUnknown || kind < firstUnknown {
				firstUnknown = kind
				hasUnknown = true
			}
		}
	}
	if hasUnknown {
		return domain.SnapshotManifest{}, fmt.Errorf("unknown snapshot kind %q", firstUnknown)
	}

	result := domain.SnapshotManifest{CompilerVersion: compilerVersion, Snapshots: make([]domain.SnapshotRef, 0, len(kinds))}
	for _, kind := range kinds {
		switch counts[kind] {
		case 0:
			return domain.SnapshotManifest{}, fmt.Errorf("missing %s snapshot", kind)
		case 1:
		default:
			return domain.SnapshotManifest{}, fmt.Errorf("duplicate %s snapshot", kind)
		}
		snapshot := byKind[kind]
		if strings.TrimSpace(snapshot.Version) == "" {
			return domain.SnapshotManifest{}, fmt.Errorf("%s snapshot version is required", kind)
		}
		if len(snapshot.Digest) != sha256.Size*2 || snapshot.Digest != strings.ToLower(snapshot.Digest) {
			return domain.SnapshotManifest{}, fmt.Errorf("%s snapshot digest must be lowercase SHA-256 hex", kind)
		}
		if _, err := hex.DecodeString(snapshot.Digest); err != nil {
			return domain.SnapshotManifest{}, fmt.Errorf("%s snapshot digest must be lowercase SHA-256 hex", kind)
		}
		sum := sha256.Sum256(snapshot.Content)
		if hex.EncodeToString(sum[:]) != snapshot.Digest {
			return domain.SnapshotManifest{}, fmt.Errorf("%s snapshot digest mismatch", kind)
		}
		result.Snapshots = append(result.Snapshots, domain.SnapshotRef{Kind: kind, Version: snapshot.Version, Digest: snapshot.Digest})
	}
	return result, nil
}
