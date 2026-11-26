package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"switchyard/internal/domain"
)

func TestMixedV2SeparatesActivationFromReturnPreparation(t *testing.T) {
	snapshots := mixedRouteFixtures(t, true, false)
	if _, _, err := CompileArtifact("tenant", MixedRouteReleaseCompiler, snapshots); err == nil {
		t.Fatal("scope-wide v1 activation accepted the cyclic topology")
	}
	for i := range snapshots {
		snapshot := &snapshots[i]
		for _, schema := range [][2]string{{MixedRouteInventorySchema, MixedRouteInventorySchemaV2},
			{MixedRouteCapabilitiesSchema, MixedRouteCapabilitiesSchemaV2}} {
			snapshot.Content = bytes.Replace(snapshot.Content, []byte(schema[0]), []byte(schema[1]), 1)
		}
		digest := sha256.Sum256(snapshot.Content)
		snapshot.Digest = hex.EncodeToString(digest[:])
	}
	if path := os.Getenv("SWITCHYARD_MIXED_V2_TEST_INPUTS"); path != "" {
		raw, err := json.Marshal(snapshots)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	var result mixedRouteCompilationV2
	if err := json.Unmarshal(raw, &result); err != nil || result.SchemaVersion != MixedRoutePlanSchemaV2 ||
		result.PlanHash != hash || len(result.Linux) != 1 || len(result.OPNsense) != 1 || len(result.Steps) != 8 {
		t.Fatalf("unexpected staged mixed artifact: %v", err)
	}
	linux, pf := result.Linux[0].scope(), result.OPNsense[0].Native.scope()
	step := func(platform RoutePlatform, scope RouteScope, stage domain.NativeStage) domain.NativePlanStep {
		t.Helper()
		id := mixedStageID(platform, mixedStageRef{scope, stage})
		for _, candidate := range result.Steps {
			if candidate.ID == id {
				return candidate
			}
		}
		t.Fatalf("missing native stage %s / %s", scope, stage)
		return domain.NativePlanStep{}
	}
	linuxReturn, linuxProtect := step(RoutePlatformLinux, linux, domain.PrepareReturn), step(RoutePlatformLinux, linux, domain.ProtectIngress)
	pfReturn, pfActive := step(RoutePlatformOPNsense, pf, domain.PrepareReturn), step(RoutePlatformOPNsense, pf, domain.ActivateIngress)
	linuxActive := step(RoutePlatformLinux, linux, domain.ActivateIngress)
	if len(linuxReturn.Prerequisites) != 0 || !slices.Equal(pfReturn.Prerequisites, []string{linuxReturn.ID}) ||
		!slices.Contains(pfActive.Prerequisites, linuxProtect.ID) || !slices.Contains(linuxActive.Prerequisites, pfActive.ID) {
		t.Fatal("the staged graph did not distinguish upstream protection, return and downstream activation")
	}
	for _, local := range []struct {
		platform RoutePlatform
		scope    RouteScope
		active   domain.NativePlanStep
	}{{RoutePlatformLinux, linux, linuxActive}, {RoutePlatformOPNsense, pf, pfActive}} {
		for _, stage := range mixedActivationStages[:3] {
			if !slices.Contains(local.active.Prerequisites, step(local.platform, local.scope, stage).ID) {
				t.Fatalf("%s activation lost its own %s proof", local.scope, stage)
			}
		}
	}
	returns := result.OPNsense[0].ReturnPaths
	if len(returns) != 1 || !returns[0].Route.Valid() || returns[0].Route.Gateway.String() != "fe80::1" ||
		returns[0].Route.GatewayPrefix.String() != "fe80::/64" || returns[0].Peer.NodeID != linux.NodeID ||
		returns[0].Selection.NextStateID != returns[0].Peer.ID {
		t.Fatal("selected PF native route and receiving state were not bound")
	}
	slices.Reverse(snapshots)
	repeated, repeatedHash, err := CompileArtifact("tenant", MixedRouteReleaseCompilerV2, snapshots)
	if err != nil || repeatedHash != hash || !bytes.Equal(raw, repeated) {
		t.Fatalf("the artifact changed after reordering frozen inputs: %v", err)
	}
	if err := ValidateObservations("tenant", MixedRouteReleaseCompilerV2, snapshots); err != nil {
		t.Fatalf("formal v2 snapshot shape was unavailable: %v", err)
	}
	protocol, port := uint8(17), uint16(41721)
	packet := CompiledPacket{NodeID: pf.NodeID, NamespaceID: pf.NamespaceID, Interface: "if-b", SubjectID: "pf-role",
		Flow: domain.Flow{Source: netip.MustParseAddr("2001:db8:10::2"), Destination: netip.MustParseAddr("2001:db8:20::3"),
			Protocol: &protocol, DestinationPort: &port}}
	explanation, err := ExplainCompiledTraffic(raw, "tenant", hash, packet)
	if err != nil || explanation.NativePFReturn == nil || *explanation.NativePFReturn != returns[0].Route {
		t.Fatalf("the explanation did not verify the bound return route: %v", err)
	}
	assertStagedRouteProjections(t, raw, hash, linux, pf)
	removed := step(RoutePlatformLinux, linux, domain.PrepareEgress).ID
	for i := range result.Steps {
		entry := &result.Steps[i]
		if entry.ID == linuxActive.ID {
			entry.Prerequisites = slices.DeleteFunc(entry.Prerequisites, func(id string) bool { return id == removed })
		}
	}
	ir, err := json.Marshal(result.IR)
	if err != nil {
		t.Fatal(err)
	}
	rebound, err := BindNativePlan("tenant", result.Inputs, ir, result.Steps)
	if err != nil {
		t.Fatalf("the general stage ordering unexpectedly enforced local ownership: %v", err)
	}
	result.PlanHash, result.Steps = rebound.Hash, rebound.Steps
	tampered, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExplainCompiledTraffic(tampered, "tenant", rebound.Hash, packet); err == nil {
		t.Fatal("an equally staged remote dependency was substituted for the required local preparation")
	}
	if cli := os.Getenv("SWITCHYARD_MIXED_V2_TEST_CLI"); cli != "" {
		assertMixedV2CLI(t, cli, snapshots, raw, hash, explanation)
	}
}

func assertMixedV2CLI(t *testing.T, cli string, snapshots []domain.Snapshot, raw []byte, hash string, expected CompiledTrafficExplanation) {
	t.Helper()
	dir := t.TempDir()
	args := []string{"compile", "--tenant", "tenant", "--compiler-version", MixedRouteReleaseCompilerV2}
	for _, snapshot := range snapshots {
		name := string(snapshot.Kind)
		if snapshot.Kind == domain.SnapshotSources {
			name = "rule-sources"
		}
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, snapshot.Content, 0600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--"+name, path, "--"+name+"-version", snapshot.Version)
	}
	for i := range 3 {
		output, err := exec.CommandContext(t.Context(), cli, args...).CombinedOutput()
		if err != nil || !bytes.Equal(bytes.TrimSuffix(output, []byte{'\n'}), raw) {
			t.Fatalf("shipped compile process %d changed the staged artifact: %v", i, err)
		}
	}
	path := filepath.Join(dir, "mixed-v2.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.CommandContext(t.Context(), cli, "explain-plan", "--tenant", "tenant", "--plan", path,
		"--plan-hash", hash, "--node", "n2", "--namespace", "pf", "--interface", "if-b", "--subject", "pf-role",
		"--src", "2001:db8:10::2", "--dst", "2001:db8:20::3", "--protocol", "17", "--port", "41721").CombinedOutput()
	var explained CompiledTrafficExplanation
	if err != nil || json.Unmarshal(output, &explained) != nil || explained.PlanHash != hash ||
		explained.NativePFReturn == nil || *explained.NativePFReturn != *expected.NativePFReturn {
		t.Fatalf("shipped explain-plan did not confirm the same native return selection: %v (%s)", err, output)
	}
	t.Logf("three shipped compile processes reproduced staged mixed v2 PlanHash %s", hash)
	t.Log("shipped explain-plan verified the bound PF FIB-0 selection; remote preparation could not substitute its local counterpart")
	for _, row := range []struct {
		platform RoutePlatform
		scope    RouteScope
	}{{RoutePlatformLinux, RouteScope{"n1", "ns"}}, {RoutePlatformOPNsense, RouteScope{"n2", "pf"}}} {
		output, err := exec.CommandContext(t.Context(), cli, "project-route-plan", "--tenant", "tenant", "--plan", path,
			"--plan-hash", hash, "--node", row.scope.NodeID, "--namespace", row.scope.NamespaceID, "--platform", string(row.platform)).CombinedOutput()
		if err != nil {
			t.Fatalf("shipped project-route-plan failed for %s: %v", row.platform, err)
		}
		artifact, stage, err := VerifyStagedRouteNodeArtifact(output, "tenant", StagedRouteScope{row.scope, row.platform}, domain.ActivateIngress, hash)
		if err != nil || stage.Local.Step.Stage != domain.ActivateIngress || (artifact.Linux != nil) == (artifact.OPNsense != nil) {
			t.Fatalf("node rejected its %s projection under the same PlanHash: %v", row.platform, err)
		}
	}
	t.Log("the shipped projection command supplied one native scope per platform; each verified its stage and prerequisites against the same PlanHash")
}

func assertStagedRouteProjections(t *testing.T, raw []byte, hash string, linux, pf RouteScope) {
	t.Helper()
	linuxScope, pfScope := StagedRouteScope{linux, RoutePlatformLinux}, StagedRouteScope{pf, RoutePlatformOPNsense}
	linuxRaw, err := ProjectStagedRouteNodeArtifact(raw, "tenant", linuxScope, hash)
	if err != nil {
		t.Fatal(err)
	}
	pfRaw, err := ProjectStagedRouteNodeArtifact(raw, "tenant", pfScope, hash)
	if err != nil {
		t.Fatal(err)
	}
	pfArtifact, pfReturn, err := VerifyStagedRouteNodeArtifact(pfRaw, "tenant", pfScope, domain.PrepareReturn, hash)
	if err != nil || pfArtifact.Linux != nil || len(pfReturn.Prerequisites) != 1 ||
		pfReturn.Prerequisites[0].Scope != linuxScope || pfReturn.Prerequisites[0].Step.Stage != domain.PrepareReturn {
		t.Fatalf("incorrect operation for PF return: %+v: %v", pfReturn, err)
	}
	linuxArtifact, linuxActive, err := VerifyStagedRouteNodeArtifact(linuxRaw, "tenant", linuxScope, domain.ActivateIngress, hash)
	if err != nil || linuxArtifact.OPNsense != nil || !slices.ContainsFunc(linuxActive.Prerequisites, func(stage StagedRouteStep) bool {
		return stage.Scope == pfScope && stage.Step.Stage == domain.ActivateIngress
	}) {
		t.Fatalf("incorrect Linux activation prerequisites: %+v: %v", linuxActive, err)
	}
	if bytes.Contains(linuxRaw, []byte(pfArtifact.OPNsense.ReturnPaths[0].RuleUUID)) ||
		bytes.Contains(pfRaw, []byte(linuxArtifact.Linux.Program.Routes[0].Destination.String())) {
		t.Fatal("one node projection included the other node's native rules")
	}
	if _, _, err := VerifyStagedRouteNodeArtifact(pfRaw, "tenant", linuxScope, domain.PrepareReturn, hash); err == nil {
		t.Fatal("a different scope accepted the PF artifact")
	}
	if _, _, err := VerifyStagedRouteNodeArtifact(linuxRaw, "foreign", linuxScope, domain.ActivateIngress, hash); err == nil {
		t.Fatal("a foreign tenant accepted the Linux artifact")
	}
	if _, _, err := VerifyStagedRouteNodeArtifact(linuxRaw, "tenant", linuxScope, domain.CleanupOldResources, hash); err == nil {
		t.Fatal("a node accepted a stage absent from the release")
	}
	pfArtifact.Scopes[0].NamespaceID = "different-namespace"
	tampered, err := json.Marshal(pfArtifact)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyStagedRouteNodeArtifact(tampered, "tenant", pfScope, domain.PrepareReturn, hash); err == nil {
		t.Fatal("substituted prerequisite namespace accepted by a node")
	}
}

func TestMixedV2RequiresSelectedPFReturnHop(t *testing.T) {
	inventory, capabilities, _ := opnsenseIPv6UDPFixture()
	witness := inventory.Witnesses[0].Path
	trace, err := ValidatePathWitness(witness)
	if err != nil {
		t.Fatal(err)
	}
	rule := capabilities.Nodes[0].Rules[0].Candidates[0].Evidence.Rule
	scope := RouteScope{"n2", "pf"}
	if _, err := exactOPNsenseReturnPath(scope, witness, trace.Return, rule); err != nil {
		t.Fatal(err)
	}
	witness.Trace.Return.States[1].RoutingContextID = "alternate-fib"
	if _, err := exactOPNsenseReturnPath(scope, witness, trace.Return, rule); err == nil {
		t.Fatal("different FIB was accepted")
	} else {
		var diagnostic CompileDiagnostic
		if !errors.As(err, &diagnostic) || diagnostic.Code != "unreachable-path" {
			t.Fatalf("unexpected diagnostic: %v", err)
		}
	}
}
