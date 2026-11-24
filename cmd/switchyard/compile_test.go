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
	dir := t.TempDir()
	args := []string{"compile", "--tenant", "tenant-a", "--compiler-version", "v1"}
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
		{"foreign source overlap", "inventory", "10.1.0.0/24", "10.0.0.128/25", "ambiguous-identity"},
		{"wildcard interface", "inventory", `"interface":"eth0"`, `"interface":"eth*"`, "stale-input"},
		{"different owner", "capabilities", `"ownerTenant":"tenant-a"`, `"ownerTenant":"tenant-b"`, "unsupported-capability"},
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
