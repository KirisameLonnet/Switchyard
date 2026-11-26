package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const compileIntentFixture = `{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}`

func compileFixtureFiles() map[string]string {
	return map[string]string{
		"intent": compileIntentFixture,
		"inventory": `{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[
		  {"tenantId":"tenant-a","subjectId":"role-a","nodeId":"node-1","namespaceId":"namespace-1","interface":"eth0","sources":["10.0.0.0/24","2001:db8:1::/64"]},
		  {"tenantId":"tenant-b","subjectId":"role-b","nodeId":"node-1","namespaceId":"namespace-1","interface":"eth0","sources":["10.1.0.0/24"]}
		]}`,
		"capabilities": `{"schemaVersion":"switchyard.compile-capabilities.v1","nodes":[
		  {"nodeId":"node-1","namespaceId":"namespace-1","platform":"linux","nftVersion":"1.1.6","inetForward":true,"ownerTenant":"tenant-a",
		   "leaseId":"lease-a","table":"owned","chain":"tenant_a","baseDigest":"` + strings.Repeat("b", 64) + `"}
		]}`,
		"rule-sources": `{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant-a","sources":[]}`,
	}
}

func runCompileFixture(t *testing.T, files map[string]string) ([]byte, error) {
	t.Helper()
	return runVersionedCompileFixture(t, "v1", files)
}

func runVersionedCompileFixture(t *testing.T, version string, files map[string]string) ([]byte, error) {
	t.Helper()
	dir := t.TempDir()
	args := []string{"compile", "--tenant", "tenant-a", "--compiler-version", version}
	for _, name := range []string{"intent", "inventory", "capabilities", "rule-sources"} {
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, []byte(files[name]), 0600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--"+name, path, "--"+name+"-version", name+"-v1")
	}
	var out bytes.Buffer
	err := run(args, &out)
	return out.Bytes(), err
}

func TestCompileLinuxBlocksEntryPoint(t *testing.T) {
	data, err := runCompileFixture(t, compileFixtureFiles())
	if err != nil {
		t.Fatal(err)
	}
	var plan compiler.LinuxBlockCompilation
	if err := json.Unmarshal(data, &plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.NativePlans) != 1 || len(plan.NativePlans[0].Program.Drop) != 2 || len(plan.Steps) != 1 ||
		plan.Steps[0].Stage != domain.ProtectIngress || len(plan.PlanHash) != 64 || plan.IR.TenantID != "tenant-a" {
		t.Fatalf("unexpected native drop plan: %+v", plan)
	}
	program := plan.NativePlans[0].Program
	if program.LeaseID != "lease-a" || program.Drop[0].SubjectID != "role-a" || program.Drop[1].SubjectID != "role-a" {
		t.Fatalf("scope or lease was lost: %+v", program)
	}
	artifact, err := json.Marshal(plan.NativePlans[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(artifact)
	if hex.EncodeToString(sum[:]) != plan.Steps[0].ArtifactDigest {
		t.Fatal("native artifact did not match the dependency step")
	}
	repeat, err := runCompileFixture(t, compileFixtureFiles())
	if err != nil || !bytes.Equal(data, repeat) {
		t.Fatalf("same files produced different plan bytes: %v", err)
	}
}

func TestScopedLinuxBlockArtifactBindsProgramToPlanHash(t *testing.T) {
	raw, err := runCompileFixture(t, compileFixtureFiles())
	if err != nil {
		t.Fatal(err)
	}
	var plan compiler.LinuxBlockCompilation
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	scoped, err := compiler.ProjectLinuxBlockArtifact(raw, "tenant-a", "node-1", "namespace-1", plan.PlanHash)
	if err != nil {
		t.Fatal(err)
	}
	if program, err := compiler.VerifyScopedLinuxBlockArtifact(scoped, "tenant-a", "node-1", "namespace-1", plan.PlanHash); err != nil || len(program.Drop) != 2 {
		t.Fatalf("authorized projection could not be used: %v", err)
	}
	if _, err := compiler.VerifyScopedLinuxBlockArtifact(scoped, "tenant-a", "node-1", "other-namespace", plan.PlanHash); err == nil {
		t.Fatal("a projection crossed its namespace")
	}
	if _, err := compiler.VerifyScopedLinuxBlockArtifact(raw, "tenant-a", "node-1", "namespace-1", plan.PlanHash); err == nil {
		t.Fatal("expected a scoped projection, accepted an unprojected release")
	}
	changed := bytes.ReplaceAll(scoped, []byte(`"role-a"`), []byte(`"role-z"`))
	if bytes.Equal(scoped, changed) {
		t.Fatal("fixture did not change the program")
	}
	if _, err := compiler.VerifyScopedLinuxBlockArtifact(changed, "tenant-a", "node-1", "namespace-1", plan.PlanHash); err == nil {
		t.Fatal("changing a role did not invalidate its artifact step")
	}
}

func TestCompileLinuxBlocksFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		file string
		old  string
		next string
		code string
	}{
		{"route", "intent", `"kind":"block"`, `"kind":"route","egress":"exit-a"`, "unsupported-capability"},
		{"unknown feature", "capabilities", `"inetForward":true`, `"inetForward":false`, "unsupported-capability"},
		{"OpenWrt native capability required", "capabilities", `"platform":"linux"`, `"platform":"openwrt"`, "unsupported-capability"},
		{"foreign source overlap", "inventory", "10.1.0.0/24", "10.0.0.128/25", "ambiguous-identity"},
		{"wildcard interface", "inventory", `"interface":"eth0"`, `"interface":"eth*"`, "stale-input"},
		{"different owner", "capabilities", `"ownerTenant":"tenant-a"`, `"ownerTenant":"tenant-b"`, "unsupported-capability"},
		{"unknown schema", "capabilities", compiler.CapabilitiesCompileSchema, "switchyard.compile-pf-capabilities.v1", "unsupported-capability"},
		{"ambiguous schema", "capabilities", `"schemaVersion":`, `"schemaVersion":"unknown","schemaVersion":`, "unsupported-capability"},
		{"missing lease", "capabilities", `"leaseId":"lease-a"`, `"leaseId":""`, "ownership-conflict"},
		{"incomplete inventory", "inventory", `"complete":true`, `"complete":false`, "stale-input"},
		{"duplicate capability field", "capabilities", `"inetForward":true`, `"inetForward":false,"inetForward":true`, "unsupported-capability"},
		{"external objects", "rule-sources", `"sources":[]`, `"sources":["upstream"]`, "unsupported-capability"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := compileFixtureFiles()
			files[tc.file] = strings.Replace(files[tc.file], tc.old, tc.next, 1)
			data, err := runCompileFixture(t, files)
			var diagnostic compiler.CompileDiagnostic
			if len(data) != 0 || !errors.As(err, &diagnostic) || diagnostic.Code != tc.code {
				t.Fatalf("wanted %s and empty output, got %v", tc.code, err)
			}
		})
	}
}

func TestCompileArtifactWithReorderedSnapshotCollection(t *testing.T) {
	files := compileFixtureFiles()
	files["inventory"] = strings.Replace(files["inventory"], `{"tenantId":"tenant-b"`,
		`{"tenantId":"tenant-a","subjectId":"role-z","nodeId":"node-z","namespaceId":"namespace-1","interface":"eth0","sources":["10.2.0.0/24"]},
		 {"tenantId":"tenant-b"`, 1)
	capabilities := files["capabilities"]
	first := strings.Index(capabilities, `{"nodeId"`)
	last := strings.LastIndexByte(capabilities, ']')
	second := strings.ReplaceAll(strings.TrimSpace(capabilities[first:last]), "node-1", "node-z")
	second = strings.ReplaceAll(second, "lease-a", "lease-z")
	files["capabilities"] = capabilities[:last] + "," + second + capabilities[last:]
	want, err := runCompileFixture(t, files)
	if err != nil {
		t.Fatal(err)
	}
	var plan compiler.LinuxBlockCompilation
	if err := json.Unmarshal(want, &plan); err != nil ||
		len(plan.NativePlans) != 2 || plan.NativePlans[0].Program.NodeID != "node-1" || plan.NativePlans[1].Program.NodeID != "node-z" {
		t.Fatalf("unexpected frozen plan: %v %s", err, want)
	}
	snapshots := make(map[domain.SnapshotKind]domain.Snapshot)
	for name, kind := range map[string]domain.SnapshotKind{
		"intent": domain.SnapshotIntent, "inventory": domain.SnapshotInventory,
		"capabilities": domain.SnapshotCapabilities, "rule-sources": domain.SnapshotSources,
	} {
		content := []byte(files[name])
		digest := sha256.Sum256(content)
		snapshots[kind] = domain.Snapshot{Kind: kind, Version: name + "-v1", Digest: hex.EncodeToString(digest[:]), Content: content}
	}
	for i := 0; i < 64; i++ {
		ordered := make([]domain.Snapshot, 0, len(snapshots))
		for _, snapshot := range snapshots {
			ordered = append(ordered, snapshot)
		}
		got, hash, err := compiler.CompileArtifact("tenant-a", "v1", ordered)
		if err != nil || hash != plan.PlanHash || !bytes.Equal(bytes.TrimSpace(want), got) {
			t.Fatalf("compile %d failed to reproduce exact plan bytes and hash: %v", i, err)
		}
	}
	for kind, snapshot := range snapshots {
		bad := make([]domain.Snapshot, 0, len(snapshots))
		for _, entry := range snapshots {
			if entry.Kind == kind {
				entry.Content = append(bytes.Clone(snapshot.Content), '\n')
			}
			bad = append(bad, entry)
		}
		var diagnostic compiler.CompileDiagnostic
		got, hash, err := compiler.CompileArtifact("tenant-a", "v1", bad)
		if got != nil || hash != "" || !errors.As(err, &diagnostic) || diagnostic.Code != "stale-input" {
			t.Fatalf("tampered %s bytes supplied an artifact or omitted the stale-input diagnostic: %v", kind, err)
		}
	}
}
