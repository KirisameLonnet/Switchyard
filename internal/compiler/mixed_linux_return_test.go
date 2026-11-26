package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestMixedLinuxReturnFreezesExactNativeTableAndPrefix(t *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	capability := linuxReturnCapability{Table: 254, DirectRoutes: []linuxDirectRoute{{"ingress", prefix}}}
	snapshots := mixedLinuxReturnSnapshots(t, false, &capability)
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	scope := StagedRouteScope{RouteScope{"n1", "ns"}, RoutePlatformLinux}
	projected, err := ProjectStagedRouteNodeArtifact(raw, "tenant", scope, hash)
	if err != nil {
		t.Fatal(err)
	}
	artifact, _, err := VerifyStagedRouteNodeArtifact(projected, "tenant", scope, domain.PrepareReturn, hash)
	if err != nil || artifact.Linux == nil || artifact.Linux.Return == nil || artifact.Linux.Return.Table != capability.Table ||
		len(artifact.Linux.Return.Prefixes) != 1 || artifact.Linux.Return.Prefixes[0] != prefix {
		t.Fatalf("projection did not bind exactly the Linux return table and native prefix: %v", err)
	}
	artifact.Linux.Return.Prefixes[0] = netip.MustParsePrefix("192.0.2.42/32")
	altered, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyStagedRouteNodeArtifact(altered, "tenant", scope, domain.PrepareReturn, hash); err == nil {
		t.Fatal("projection accepted a different on-link return prefix")
	}
	legacy, legacyHash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, mixedLinuxReturnSnapshots(t, false, nil))
	if err != nil {
		t.Fatal(err)
	}
	legacyProjection, err := ProjectStagedRouteNodeArtifact(legacy, "tenant", scope, legacyHash)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := VerifyStagedRouteNodeArtifact(legacyProjection, "tenant", scope, domain.PrepareReturn, legacyHash)
	if err != nil || old.Linux == nil || old.Linux.Return != nil {
		t.Fatalf("older v2 artifact did not remain readable without a native return proof: %v", err)
	}
}

func TestMixedLinuxReturnFailsWithoutCompleteScopeProof(t *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	for _, test := range []struct {
		name       string
		transit    bool
		capability linuxReturnCapability
		detail     string
	}{
		{"wrong-interface", false, linuxReturnCapability{Table: 254, DirectRoutes: []linuxDirectRoute{{"different", prefix}}}, "unique frozen direct route"},
		{"competing-specific-prefix", false, linuxReturnCapability{Table: 254, DirectRoutes: []linuxDirectRoute{{"ingress", prefix},
			{"ingress", netip.MustParsePrefix("192.0.2.42/32")}}}, "unique frozen direct route"},
		{"foreign-transit", true, linuxReturnCapability{Table: 254, DirectRoutes: []linuxDirectRoute{{"ingress", prefix}}}, "does not cover transit"},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, mixedLinuxReturnSnapshots(t, test.transit, &test.capability))
			if err == nil || !strings.Contains(err.Error(), test.detail) || raw != nil || hash != "" {
				t.Fatalf("unexpected return compilation result: %v", err)
			}
		})
	}
}

func mixedLinuxReturnSnapshots(t *testing.T, transit bool, capability *linuxReturnCapability) []domain.Snapshot {
	t.Helper()
	snapshots := mixedRouteFixtures(t, transit, false)
	for i := range snapshots {
		snapshot := &snapshots[i]
		switch snapshot.Kind {
		case domain.SnapshotInventory:
			snapshot.Content = []byte(strings.Replace(string(snapshot.Content), MixedRouteInventorySchema, MixedRouteInventorySchemaV2, 1))
		case domain.SnapshotCapabilities:
			var caps mixedObservation
			var linux hostCapabilities
			if json.Unmarshal(snapshot.Content, &caps) != nil || json.Unmarshal(caps.Linux, &linux) != nil {
				t.Fatal("invalid mixed fixture capabilities")
			}
			caps.SchemaVersion = MixedRouteCapabilitiesSchemaV2
			linux.Nodes[0].Return = capability
			var err error
			caps.Linux, err = json.Marshal(linux)
			if err != nil {
				t.Fatal(err)
			}
			snapshot.Content, err = json.Marshal(caps)
			if err != nil {
				t.Fatal(err)
			}
		default:
			continue
		}
		digest := sha256.Sum256(snapshot.Content)
		snapshot.Digest = hex.EncodeToString(digest[:])
	}
	return snapshots
}
