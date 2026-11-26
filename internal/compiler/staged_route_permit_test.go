package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestStagedRoutePermitRequiresExactProjectedProgramAndPins(t *testing.T) {
	snapshots := mixedRouteFixtures(t, true, false)
	for i := range snapshots {
		data := snapshots[i].Content
		data = bytes.Replace(data, []byte(MixedRouteInventorySchema), []byte(MixedRouteInventorySchemaV2), 1)
		data = bytes.Replace(data, []byte(MixedRouteCapabilitiesSchema), []byte(MixedRouteCapabilitiesSchemaV2), 1)
		digest := sha256.Sum256(data)
		snapshots[i].Content, snapshots[i].Digest = data, hex.EncodeToString(digest[:])
	}
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	scope := StagedRouteScope{RouteScope{"n2", "pf"}, RoutePlatformOPNsense}
	projected, err := ProjectStagedRouteNodeArtifact(raw, "tenant", scope, hash)
	if err != nil {
		t.Fatal(err)
	}
	_, operation, err := VerifyStagedRouteNodeArtifact(projected, "tenant", scope, domain.PrepareReturn, hash)
	if err != nil || len(operation.Prerequisites) != 1 {
		t.Fatalf("unproven setup stage: %v", err)
	}
	digest := sha256.Sum256(projected)
	now := time.Date(2026, 11, 26, 1, 3, 0, 0, time.UTC)
	target := operation.Local.Identity("tenant")
	permit := domain.RouteStagePermit{
		SchemaVersion: domain.RouteStagePermitVersion,
		Target:        target, AttemptFence: 1, OperationID: "pf-return-1",
		Assignment: domain.RouteStageAssignment{
			Scope: target.Scope, Platform: target.Platform, AuthorityID: "authority", Epoch: "epoch",
			AuthorityGeneration: 1, Fence: 2, ExpectedRevision: 1, ProjectedArtifactDigest: hex.EncodeToString(digest[:]),
			Release: domain.RouteStageRelease{
				ResourceID: "policy", WorkID: "work-" + strings.Repeat("a", 64), Revision: 2,
				InputGeneration: 1, PlanHash: hash, ArtifactDigest: strings.Repeat("b", 64),
			},
		},
		Prerequisites: []domain.RouteStagePin{
			{Identity: operation.Prerequisites[0].Identity("tenant"), AssignmentFence: 3,
				AttemptFence: 2, ReceiptDigest: strings.Repeat("c", 64), ReadyRevision: 900},
		},
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
	}
	if _, verified, err := VerifyStagedRoutePermit(projected, permit, now); err != nil || verified.Local.Step.Stage != domain.PrepareReturn {
		t.Fatalf("valid prepare-return permit was refused: %v", err)
	}
	for _, change := range []func(*domain.RouteStagePermit){
		func(p *domain.RouteStagePermit) { p.Prerequisites = nil },
		func(p *domain.RouteStagePermit) { p.Prerequisites[0].Identity.Scope.NamespaceID = "another-scope" },
		func(p *domain.RouteStagePermit) { p.Prerequisites[0].Identity.Stage = domain.ProtectIngress },
		func(p *domain.RouteStagePermit) { p.Target.Stage = domain.ActivateIngress },
		func(p *domain.RouteStagePermit) { p.Target.ProgramDigest = strings.Repeat("d", 64) },
	} {
		changed := permit
		changed.Prerequisites = slices.Clone(permit.Prerequisites)
		change(&changed)
		if _, _, err := VerifyStagedRoutePermit(projected, changed, now); err == nil {
			t.Fatalf("a changed stage or prerequisite was accepted: %+v", changed)
		}
	}
	if _, _, err := VerifyStagedRoutePermit(append(projected, '\n'), permit, now); err == nil {
		t.Fatal("an alternate byte encoding bypassed the exact projected artifact digest")
	}
	if _, _, err := VerifyStagedRoutePermit(projected, permit, now.Add(time.Minute)); err == nil {
		t.Fatal("expired prepare permit was accepted")
	}
}
