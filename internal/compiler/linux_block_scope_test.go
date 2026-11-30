package compiler

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func scopedBlockSnapshots(t *testing.T) []domain.Snapshot {
	t.Helper()
	return []domain.Snapshot{
		snapshot(domain.SnapshotIntent, "intent-1", `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`),
		snapshot(domain.SnapshotInventory, "inventory-1", `{"schemaVersion":"switchyard.compile-scoped-inventory.v1","complete":true,"scope":{"schemaVersion":"switchyard.linux-block-scope.v1","internetDestinations":["0.0.0.0/0","::/0"],"internalDestinations":["198.51.100.10/32","2001:db8::10/128"],"managementDestinations":["198.51.100.20/32","2001:db8::20/128"]},"ingress":[{"tenantId":"tenant-a","subjectId":"subject-a","nodeId":"node-a","namespaceId":"namespace-a","interface":"ingress","sources":["192.0.2.2/32","2001:db8:1::2/128"]}]}`),
		snapshot(domain.SnapshotCapabilities, "capabilities-1", `{"schemaVersion":"switchyard.compile-scoped-capabilities.v1","nodes":[{"nodeId":"node-a","namespaceId":"namespace-a","platform":"linux","nftVersion":"1.1.7","inetForward":true,"ownerTenant":"tenant-a","leaseId":"lease-a","table":"table_a","chain":"chain_a","baseDigest":"`+strings.Repeat("a", 64)+`"}]}`),
		snapshot(domain.SnapshotSources, "sources-1", `{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant-a","sources":[]}`),
	}
}

func TestLinuxScopedBlockCapabilityAndArtifact(t *testing.T) {
	inputs := scopedBlockSnapshots(t)
	version, err := ReleaseCompilerVersion(inputs[2])
	if err != nil || version != LinuxScopedBlockReleaseCompiler {
		t.Fatalf("capability version: %s %v", version, err)
	}
	raw, hash, err := CompileArtifact("tenant-a", version, inputs)
	if err != nil {
		t.Fatal(err)
	}
	program, err := VerifyLinuxBlockArtifact(raw, "tenant-a", "node-a", "namespace-a", hash)
	if err != nil || program.Scope == nil {
		t.Fatalf("verified scope: %+v %v", program, err)
	}
	rules, err := LinuxBlockRules(program)
	if err != nil || len(rules) != 6 {
		t.Fatalf("expanded rules: %+v %v", rules, err)
	}
	for index, rule := range rules {
		if rule.Return != (index%3 < 2) || rule.Destination.Addr().BitLen() != rule.Source.Source.Addr().BitLen() {
			t.Fatalf("protection order or family: %+v", rule)
		}
	}
	projected, err := ProjectLinuxBlockArtifact(raw, "tenant-a", "node-a", "namespace-a", hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyScopedLinuxBlockArtifact(projected, "tenant-a", "node-a", "namespace-a", hash); err != nil {
		t.Fatal(err)
	}
	var changed LinuxBlockCompilation
	if err := json.Unmarshal(raw, &changed); err != nil {
		t.Fatal(err)
	}
	changed.NativePlans[0].Program.Scope.InternalDestinations[0] = netip.MustParsePrefix("198.51.100.11/32")
	if _, err := VerifyLinuxBlockProgram("tenant-a", "node-a", "namespace-a", hash, changed); err == nil {
		t.Fatal("scope change retained plan authorization")
	}
	changedRaw, changedHash, err := CompileArtifact("tenant-a", version, replaceScopedSnapshot(inputs, 1, strings.Replace(string(inputs[1].Content), "198.51.100.10/32", "198.51.100.11/32", 1)))
	if err != nil || len(changedRaw) == 0 || changedHash == hash {
		t.Fatalf("scope change did not bind plan hash: %v", err)
	}
	for _, legacy := range []string{LinuxBlockReleaseCompiler, "legacy-custom"} {
		if _, _, err := CompileArtifact("tenant-a", legacy, inputs); err == nil {
			t.Fatal("legacy compiler accepted scoped capability")
		}
		if err := ValidateObservations("tenant-a", legacy, inputs); err == nil {
			t.Fatal("legacy observation validation accepted scoped capability")
		}
	}
	if rows, err := InventoryEgressCatalog("tenant-a", version, inputs); err != nil || len(rows) != 0 {
		t.Fatalf("block catalogue invented egresses: %+v %v", rows, err)
	}
}

func replaceScopedSnapshot(inputs []domain.Snapshot, index int, content string) []domain.Snapshot {
	copy := append([]domain.Snapshot(nil), inputs...)
	copy[index] = snapshot(inputs[index].Kind, inputs[index].Version, content)
	return copy
}

func TestLinuxScopedBlockRejectsUnknownOrAmbiguousScope(t *testing.T) {
	inputs := scopedBlockSnapshots(t)
	for _, content := range []string{
		strings.Replace(string(inputs[1].Content), `"scope":{`, `"scope":{"unknown":true,`, 1),
		strings.Replace(string(inputs[1].Content), `"managementDestinations":["198.51.100.20/32","2001:db8::20/128"]`, `"managementDestinations":null`, 1),
		strings.Replace(string(inputs[1].Content), `"internetDestinations":["0.0.0.0/0","::/0"]`, `"internetDestinations":[]`, 1),
		strings.Replace(string(inputs[1].Content), `"0.0.0.0/0","::/0"`, `"0.0.0.0/0","192.0.2.0/24"`, 1),
		strings.Replace(string(inputs[1].Content), domain.LinuxBlockScopeVersion, "switchyard.linux-block-scope.unknown", 1),
	} {
		if raw, hash, err := CompileArtifact("tenant-a", LinuxScopedBlockReleaseCompiler, replaceScopedSnapshot(inputs, 1, content)); err == nil || len(raw) != 0 || hash != "" {
			t.Fatalf("invalid scope produced release: %s %v", content, err)
		}
	}
	legacyCapabilities := strings.Replace(string(inputs[2].Content), ScopedBlockCapabilitiesSchema, CapabilitiesCompileSchema, 1)
	if _, _, err := CompileArtifact("tenant-a", LinuxScopedBlockReleaseCompiler, replaceScopedSnapshot(inputs, 2, legacyCapabilities)); err == nil {
		t.Fatal("old capability silently gained scope")
	}
}

func TestLinuxScopedBlockExpansionIsBoundedAndCanonical(t *testing.T) {
	scope := domain.LinuxBlockScope{SchemaVersion: domain.LinuxBlockScopeVersion, InternetDestinations: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, InternalDestinations: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}, ManagementDestinations: []netip.Prefix{}}
	program := domain.LinuxBlockProgram{Scope: &scope}
	for index := 0; index < 128; index++ {
		program.Drop = append(program.Drop, domain.LinuxForwardBlock{SubjectID: "subject", Interface: "ingress", Source: netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(index)}), 32)})
	}
	if rules, err := LinuxBlockRules(program); err != nil || len(rules) != MaxLinuxBlockRules {
		t.Fatalf("bounded expansion: %d %v", len(rules), err)
	}
	program.Drop = append(program.Drop, program.Drop[0])
	if _, err := LinuxBlockRules(program); err == nil {
		t.Fatal("oversized native batch accepted")
	}
	program.Drop = program.Drop[:1]
	scope.InternalDestinations = append(scope.InternalDestinations, netip.MustParsePrefix("192.0.2.10/32"))
	if _, err := LinuxBlockRules(program); err == nil {
		t.Fatal("noncanonical artifact order accepted")
	}
}
