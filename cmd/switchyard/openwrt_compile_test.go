package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func openWrtCompileFixtureFiles() map[string]string {
	files := compileFixtureFiles()
	digest := strings.Repeat("b", 64)
	files["capabilities"] = `{"schemaVersion":"switchyard.openwrt-fw4-capabilities.v1","nodes":[` +
		`{"nodeId":"node-1","namespaceId":"namespace-1","systemVersion":"25.12.6","target":"x86/64","ownerTenant":"tenant-a",` +
		`"lease":{"leaseId":"edge_a","networkInterface":"guest-lan"},"expected":{"l3Device":"eth0","networkSha256":"` + digest +
		`","firewallSha256":"` + digest + `","definitionsSha256":"` + digest + `","forwardJumpSha256":"` + digest +
		`","activeChainSha256":"` + digest + `"}}]}`
	return files
}

func TestImmortalWrtCapabilityRequiresExplicitDistribution(t *testing.T) {
	files := openWrtCompileFixtureFiles()
	files["capabilities"] = strings.Replace(files["capabilities"], `"systemVersion":"25.12.6"`, `"systemVersion":"24.10.4","distribution":"ImmortalWrt"`, 1)
	raw, err := runVersionedCompileFixture(t, compiler.OpenWrtBlockReleaseCompiler, files)
	var plan compiler.OpenWrtBlockCompilation
	if err != nil || json.Unmarshal(raw, &plan) != nil || len(plan.NativePlans) != 1 {
		t.Fatalf("explicit ImmortalWrt profile did not compile: %v %s", err, raw)
	}
	if _, err := compiler.ProjectOpenWrtBlockArtifact(raw, "tenant-a", "node-1", "namespace-1", plan.PlanHash); err != nil {
		t.Fatalf("ImmortalWrt artifact did not verify: %v", err)
	}
	for _, replacement := range []string{``, `,"distribution":"OpenWrt"`, `,"distribution":"OtherWrt"`} {
		invalid := openWrtCompileFixtureFiles()
		invalid["capabilities"] = strings.Replace(files["capabilities"], `,"distribution":"ImmortalWrt"`, replacement, 1)
		if data, err := runVersionedCompileFixture(t, compiler.OpenWrtBlockReleaseCompiler, invalid); err == nil || len(data) != 0 {
			t.Fatal("a derivative was inferred from its version number")
		}
	}
}

func TestCompileAndExplainOpenWrtFW4Block(t *testing.T) {
	files := openWrtCompileFixtureFiles()
	const version = compiler.OpenWrtBlockReleaseCompiler
	digest := strings.Repeat("b", 64)
	raw, err := runVersionedCompileFixture(t, version, files)
	var plan compiler.OpenWrtBlockCompilation
	if err != nil || json.Unmarshal(raw, &plan) != nil || len(plan.NativePlans) != 1 || len(plan.Steps) != 1 {
		t.Fatalf("valid dual-stack OpenWrt fixture did not compile: %v (%s)", err, raw)
	}
	program := plan.NativePlans[0]
	if !program.Program.Valid() || len(program.Program.SourcePrefixes) != 2 || program.Program.Lease.NetworkInterface != "guest-lan" ||
		program.Program.Expected.L3Device != "eth0" || program.Program.Expected.ActiveChainDigest != digest ||
		strings.Join(program.Subjects, ",") != "role-a,role-a" ||
		program.Program.SourcePrefixes[0].String() != "10.0.0.0/24" || program.Program.SourcePrefixes[1].String() != "2001:db8:1::/64" {
		t.Fatalf("native plan did not preserve the exact owned role, lease and prior state: %+v", program)
	}
	repeated, err := runVersionedCompileFixture(t, version, files)
	if err != nil || !bytes.Equal(raw, repeated) {
		t.Fatalf("the same frozen input did not reproduce the artifact: %v", err)
	}
	scoped, err := compiler.ProjectOpenWrtBlockArtifact(raw, "tenant-a", "node-1", "namespace-1", plan.PlanHash)
	if err != nil {
		t.Fatal(err)
	}
	projection, err := json.Marshal(scoped)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compiler.VerifyScopedOpenWrtBlockArtifact(projection, "tenant-a", "node-1", "namespace-1", plan.PlanHash); err != nil {
		t.Fatalf("authentic scoped proof failed: %v", err)
	}
	if _, err := compiler.VerifyScopedOpenWrtBlockArtifact(projection, "tenant-a", "node-1", "foreign", plan.PlanHash); err == nil {
		t.Fatal("scoped proof crossed namespace")
	}
	if _, err := compiler.VerifyScopedOpenWrtBlockArtifact(raw, "tenant-a", "node-1", "namespace-1", plan.PlanHash); err == nil {
		t.Fatal("scoped verifier accepted the full release")
	}
	path := filepath.Join(t.TempDir(), "openwrt-plan.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"explain-plan", "--tenant", "tenant-a", "--plan", path, "--plan-hash", plan.PlanHash,
		"--node", "node-1", "--namespace", "namespace-1", "--interface", "eth0", "--subject", "role-a",
		"--src", "2001:db8:1::5", "--dst", "2001:db8:2::6", "--protocol", "6", "--port", "443"}
	var out bytes.Buffer
	var explanation compiler.CompiledTrafficExplanation
	if err := run(args, &out); err != nil || json.Unmarshal(out.Bytes(), &explanation) != nil ||
		explanation.Disposition != domain.ActionBlock || len(explanation.NativeRules) != 1 ||
		explanation.NativeRules[0].Chain != "swy_edge_a" || explanation.NativeRules[0].RuleIndex != 2 {
		t.Fatalf("could not verify the PlanHash and explain the owned IPv6 role: %v (%s)", err, &out)
	}
	if err := os.WriteFile(path, bytes.Replace(raw, []byte(`"guest-lan"`), []byte(`"local-lan"`), 1), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(args, &out); err == nil || out.Len() != 0 {
		t.Fatal("the original PlanHash accepted a changed OpenWrt lease")
	}
	if data, err := runVersionedCompileFixture(t, "v1", files); err == nil || len(data) != 0 {
		t.Fatal("an unbound compiler version produced an OpenWrt artifact")
	}
	for _, test := range []struct{ file, before, after string }{
		{"capabilities", `"ownerTenant":"tenant-a"`, `"ownerTenant":"tenant-b"`},
		{"capabilities", `"systemVersion":"25.12.6"`, `"systemVersion":"24.10.0"`},
		{"capabilities", `"l3Device":"eth0"`, `"l3Device":"eth1"`},
		{"inventory", `"subjectId":"role-b","nodeId":"node-1","namespaceId":"namespace-1"`, `"subjectId":"role-b","nodeId":"node-1","namespaceId":"different"`},
	} {
		prior := files[test.file]
		files[test.file] = strings.Replace(prior, test.before, test.after, 1)
		if files[test.file] == prior {
			t.Fatalf("fixture cannot change %s", test.before)
		}
		if data, err := runVersionedCompileFixture(t, version, files); err == nil || len(data) != 0 {
			t.Fatalf("nonmatching %s produced a native plan", test.after)
		}
		files[test.file] = prior
	}
}
