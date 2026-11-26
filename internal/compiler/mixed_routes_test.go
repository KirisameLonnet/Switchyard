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
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestMixedRoutesBindOneActivationGraph(t *testing.T) {
	snapshots := mixedRouteFixtures(t, false, false)
	raw, digest, err := CompileArtifact("tenant", MixedRouteReleaseCompiler, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	var plan mixedRouteCompilation
	if json.Unmarshal(raw, &plan) != nil || plan.PlanHash != digest || plan.SchemaVersion != MixedRoutePlanSchema ||
		len(plan.Linux) != 1 || len(plan.OPNsense) != 1 || len(plan.Steps) != 8 {
		t.Fatal("both platforms did not contribute to one mixed artifact")
	}
	linux, pf := plan.Linux[0], plan.OPNsense[0]
	if !slices.Equal(linux.PrerequisiteScopes, []LinuxHostScope{pf.scope()}) || len(pf.PrerequisiteScopes) != 0 ||
		linux.Program.Routes[0].WireGuard == nil || len(pf.Routes[0].Candidates) != 1 {
		t.Fatal("mixed plan lost its selected tunnel, PF rule, or dependency")
	}
	linuxActivation := hostStepID(linux.scope(), domain.ActivateIngress)
	pfActivation := opnsenseStepID(pf.scope(), domain.ActivateIngress)
	find := func(id string) int {
		return slices.IndexFunc(plan.Steps, func(step domain.NativePlanStep) bool { return step.ID == id })
	}
	if pfIndex, linuxIndex := find(pfActivation), find(linuxActivation); pfIndex < 0 || linuxIndex <= pfIndex ||
		!slices.Contains(plan.Steps[linuxIndex].Prerequisites, pfActivation) {
		t.Fatal("Linux could activate before its required OPNsense scope")
	}
	version, err := ReleaseCompilerVersion(snapshots[2])
	if err != nil || version != MixedRouteReleaseCompiler || ValidateObservations("tenant", version, snapshots) != nil {
		t.Fatalf("the control plane did not select and validate both native observation sections: %v", err)
	}
	if _, _, err := CompileArtifact("tenant", LinuxWireGuardRangeReleaseCompiler, snapshots); err == nil {
		t.Fatal("a legacy compiler version accepted the mixed capability encoding")
	}
	classified, err := MixedRoutePrerequisites(linux.PrerequisiteScopes, plan.Steps)
	if err != nil || !slices.Equal(classified, []RouteScopePlatform{{pf.scope(), RoutePlatformOPNsense}}) {
		t.Fatalf("the verified Linux dependency did not resolve to the only platform step: %v %v", classified, err)
	}
	slices.Reverse(snapshots)
	reordered, reorderedDigest, err := CompileArtifact("tenant", MixedRouteReleaseCompiler, snapshots)
	if err != nil || digest != reorderedDigest || !bytes.Equal(raw, reordered) {
		t.Fatalf("reordering the four fixed inputs changed the plan: %v", err)
	}
}

func TestMixedRoutesAcrossProcesses(t *testing.T) {
	const outputEnv = "SWITCHYARD_MIXED_TEST_ARTIFACT"
	snapshots := mixedRouteFixtures(t, false, false)
	if output := os.Getenv("SWITCHYARD_MIXED_TEST_INPUTS"); output != "" {
		raw, err := json.Marshal(snapshots)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(output, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, digest, err := CompileArtifact("tenant", MixedRouteReleaseCompiler, snapshots)
	if err != nil {
		t.Fatal(err)
	}
	if output := os.Getenv(outputEnv); output != "" {
		if err := os.WriteFile(output, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	if cli := os.Getenv("SWITCHYARD_MIXED_TEST_CLI"); cli != "" {
		args := []string{"compile", "--tenant", "tenant", "--compiler-version", MixedRouteReleaseCompiler}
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
		for i := range 4 {
			output, err := exec.CommandContext(t.Context(), cli, args...).CombinedOutput()
			if err != nil || !bytes.Equal(bytes.TrimSuffix(output, []byte{'\n'}), raw) {
				t.Fatalf("shipped compile process %d did not reproduce the mixed plan: %v (%s)", i, err, output)
			}
		}
		planFile := filepath.Join(dir, "mixed-plan.json")
		if err := os.WriteFile(planFile, raw, 0600); err != nil {
			t.Fatal(err)
		}
		for _, row := range []struct {
			args []string
			pf   bool
		}{
			{[]string{"--node", "n1", "--namespace", "ns", "--interface", "ingress", "--subject", "role",
				"--src", "192.0.2.42", "--dst", "203.0.113.80", "--port", "4443"}, false},
			{[]string{"--node", "n2", "--namespace", "pf", "--interface", "if-b", "--subject", "pf-role",
				"--src", "2001:db8:10::2", "--dst", "2001:db8:20::3", "--port", "41721"}, true},
		} {
			explain := []string{"explain-plan", "--tenant", "tenant", "--plan", planFile, "--plan-hash", digest, "--protocol", "17"}
			output, err := exec.CommandContext(t.Context(), cli, append(explain, row.args...)...).CombinedOutput()
			var result CompiledTrafficExplanation
			if err != nil || json.Unmarshal(output, &result) != nil || result.PlanHash != digest ||
				result.Disposition != domain.ActionRoute || (result.NativePFRule != nil) != row.pf || (result.Route == nil) != row.pf {
				t.Fatalf("shipped explain-plan failed for PF=%t: %v (%s)", row.pf, err, output)
			}
		}
		t.Logf("four shipped compile processes reproduced the mixed artifact with PlanHash %s", digest)
		t.Log("shipped explain-plan verified both native mappings under the same PlanHash")
		return
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		path := filepath.Join(dir, "artifact.json")
		cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestMixedRoutesAcrossProcesses$")
		cmd.Env = append(os.Environ(), outputEnv+"="+path)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("fresh compiler process %d failed: %v (%s)", i, err, output)
		}
		next, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(next, raw) {
			t.Fatalf("fresh compiler process %d changed fixed PlanHash or artifact: %v", i, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMixedRoutesVerifyScopedPrograms(t *testing.T) {
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompiler, mixedRouteFixtures(t, false, false))
	if err != nil {
		t.Fatal(err)
	}
	linux, err := VerifyLinuxHostArtifact(raw, "tenant", "n1", "ns", hash)
	if err != nil || VerifyLinuxHostNodeArtifact(linux, "tenant", "n1", "ns", hash) != nil {
		t.Fatalf("Linux scope did not verify against the mixed release: %v", err)
	}
	pf, err := ProjectOPNsenseRouteArtifact(raw, "tenant", "n2", "pf", hash)
	if err != nil || VerifyOPNsenseNodeArtifact(pf, "tenant", "n2", "pf", hash) != nil ||
		pf.IRDigest != linux.IRDigest || !sameNativeSteps(pf.Steps, linux.Steps) {
		t.Fatalf("OPNsense did not independently verify the same mixed identity: %v", err)
	}
	linuxBytes, err := json.Marshal(linux)
	if err != nil {
		t.Fatal(err)
	}
	pfBytes, err := json.Marshal(pf)
	if err != nil || bytes.Contains(linuxBytes, []byte(pf.Plan.Routes[0].Candidates[0].Evidence.Rule.UUID)) ||
		bytes.Contains(pfBytes, []byte(linux.Plan.Program.Routes[0].Destination.String())) {
		t.Fatal("a scope projection disclosed the other platform's native plan")
	}
	if _, err := VerifyLinuxHostArtifact(raw, "tenant", "n2", "pf", hash); err == nil {
		t.Fatal("a Linux scope projection accepted a PF-only scope")
	}
	if _, err := ProjectOPNsenseRouteArtifact(raw, "foreign", "n2", "pf", hash); err == nil {
		t.Fatal("the PF projection accepted a foreign tenant")
	}
	if _, err := ProjectOPNsenseRouteArtifact(raw, "tenant", "n2", "pf", strings.Repeat("a", 64)); err == nil {
		t.Fatal("the PF projection accepted a different authorized PlanHash")
	}
	var modified mixedRouteCompilation
	if err := json.Unmarshal(raw, &modified); err != nil {
		t.Fatal(err)
	}
	modified.Linux[0].PrerequisiteScopes = nil
	altered, err := json.Marshal(modified)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProjectOPNsenseRouteArtifact(altered, "tenant", "n2", "pf", hash); err == nil {
		t.Fatal("PF projection accepted a rewrite of the other platform's required activation")
	}
	linux.Plan.PrerequisiteScopes = nil
	if VerifyLinuxHostNodeArtifact(linux, "tenant", "n1", "ns", hash) == nil {
		t.Fatal("Linux node accepted a local artifact with the PF dependency removed")
	}
	pf.Plan.Routes[0].Candidates[0].Evidence.Rule.Sequence++
	if VerifyOPNsenseNodeArtifact(pf, "tenant", "n2", "pf", hash) == nil {
		t.Fatal("the PF node accepted a changed native rule")
	}
}

func TestMixedRoutesExplainOnlyKnownIngress(t *testing.T) {
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompiler, mixedRouteFixtures(t, false, false))
	if err != nil {
		t.Fatal(err)
	}
	protocol, port := uint8(17), uint16(41721)
	packet := CompiledPacket{NodeID: "n2", NamespaceID: "pf", Interface: "if-b", SubjectID: "pf-role",
		Flow: domain.Flow{Source: netip.MustParseAddr("2001:db8:10::2"), Destination: netip.MustParseAddr("2001:db8:20::3"),
			Protocol: &protocol, DestinationPort: &port}}
	result, err := ExplainCompiledTraffic(raw, "tenant", hash, packet)
	if err != nil || result.NativePFRule == nil || result.RuleID != "pf" || len(result.PlannedPFGateways) != 1 {
		t.Fatalf("expected frozen PF rule and gateway: %+v, %v", result, err)
	}
	port++
	result, err = ExplainCompiledTraffic(raw, "tenant", hash, packet)
	if err != nil || result.Disposition != domain.ActionBlock || result.NativePFRule != nil {
		t.Fatalf("a different port did not take the blocked default: %+v, %v", result, err)
	}
	packet.SubjectID = "different-role"
	if _, err := ExplainCompiledTraffic(raw, "tenant", hash, packet); !errors.Is(err, ErrUnprovenIngress) {
		t.Fatalf("an unknown ingress role was accepted: %v", err)
	}
}

func TestMixedRoutesRejectPFPolicyMismatchEvenWithReboundHash(t *testing.T) {
	raw, hash, err := CompileArtifact("tenant", MixedRouteReleaseCompiler, mixedRouteFixtures(t, false, false))
	if err != nil {
		t.Fatal(err)
	}
	release, _, err := verifyMixedRouteArtifact(raw, "tenant", hash)
	if err != nil {
		t.Fatal(err)
	}
	for i := range release.IR.Policy.Policy.Rules {
		rule := &release.IR.Policy.Policy.Rules[i]
		if rule.ID == "pf" {
			rule.Action.Egress = "different-exit"
		}
	}
	ir, err := json.Marshal(release.IR)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := BindNativePlan("tenant", release.Inputs, ir, release.Steps)
	if err != nil {
		t.Fatal(err)
	}
	release.PlanHash = identity.Hash
	altered, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProjectOPNsenseRouteArtifact(altered, "tenant", "n2", "pf", release.PlanHash); err == nil {
		t.Fatal("accepted PF that disagrees with the frozen policy even after recomputing a valid PlanHash")
	}
}

func TestMixedRoutesRejectConflictingOwnershipAndCycle(t *testing.T) {
	for _, test := range []struct {
		name, code, field string
		cycle, overlap    bool
	}{
		{"platform ownership", "ownership-conflict", "capabilities", false, true},
		{"platform dependency cycle", "unreachable-path", "dependencies", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, digest, err := CompileArtifact("tenant", MixedRouteReleaseCompiler, mixedRouteFixtures(t, test.cycle, test.overlap))
			var diagnostic CompileDiagnostic
			if len(raw) != 0 || digest != "" || !errors.As(err, &diagnostic) || diagnostic.Code != test.code || diagnostic.Field != test.field {
				t.Fatalf("invalid mixed release produced an artifact or had the wrong diagnostic: %v", err)
			}
		})
	}
}

func mixedRouteFixtures(t *testing.T, cycle, overlap bool) []domain.Snapshot {
	t.Helper()
	hostCaps, hostInv, _ := directWireGuardCompileFixture(domain.PathIPv4)
	pfInv, pfCaps, _ := opnsenseIPv6UDPFixture()
	if !cycle {
		path := pfInv.Witnesses[0].Path.Trace
		for _, states := range [][]domain.ForwardingState{path.Forward.States, path.Return.States} {
			for i := range states {
				if states[i].NodeID == "n1" {
					states[i].NodeID = "pf-neighbor"
				}
			}
		}
	}
	if overlap {
		other := hostCaps.Nodes[0]
		other.NodeID, other.NamespaceID = pfCaps.Nodes[0].NodeID, "foreign-linux"
		hostCaps.Nodes = append(hostCaps.Nodes, other)
	}
	jsonBytes := func(value any) json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	inventory := jsonBytes(mixedObservation{MixedRouteInventorySchema, jsonBytes(hostInv), jsonBytes(pfInv)})
	inventory = []byte(strings.NewReplacer(`"First":`, `"first":`, `"Last":`, `"last":`).Replace(string(inventory)))
	capabilities := jsonBytes(mixedObservation{MixedRouteCapabilitiesSchema, jsonBytes(hostCaps), jsonBytes(pfCaps)})
	intent := []byte(`{
		"schemaVersion":"switchyard.intent.v1","tenantId":"tenant","defaultAction":{"kind":"block"},"addressGroups":[],
		"rules":[
			{"id":"tunnel","order":10,"match":{"sources":["192.0.2.42/32"],"destinations":["203.0.113.80/32"],"protocols":[17],"destinationPorts":[{"first":4443,"last":4443}]},"action":{"kind":"route","egress":"tunnel"}},
			{"id":"pf","order":20,"match":{"sources":["2001:db8:10::2/128"],"destinations":["2001:db8:20::3/128"],"protocols":[17],"destinationPorts":[{"first":41721,"last":41721}]},"action":{"kind":"route","egress":"exit"}}
		]
	}`)
	snapshots := []domain.Snapshot{
		{Kind: domain.SnapshotIntent, Content: intent},
		{Kind: domain.SnapshotInventory, Content: inventory},
		{Kind: domain.SnapshotCapabilities, Content: capabilities},
		{Kind: domain.SnapshotSources, Content: []byte(`{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant","sources":[]}`)},
	}
	for i := range snapshots {
		digest := sha256.Sum256(snapshots[i].Content)
		snapshots[i].Version, snapshots[i].Digest = "mixed-route-test", hex.EncodeToString(digest[:])
	}
	return snapshots
}
