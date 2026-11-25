//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	clientv3 "go.etcd.io/etcd/client/v3"
	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type routedSourceFixture struct {
	inputs      domain.CompilationInputs
	policy      []byte
	policyFile  string
	sourcesFile string
}

func prepareRoutedIPSource(t *testing.T, ctx context.Context, dir string, config serveConfig,
	store *clientv3.Client, inputs domain.CompilationInputs, original []byte,
) routedSourceFixture {
	t.Helper()
	tenant := inputs.TenantID
	root := filepath.Join(dir, "tenant-import")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "source-import.json")
	raw := []byte("# upstream example\r\n2001:DB8:80::1\r\n203.0.113.80/32 # literal\n203.0.113.80\n")
	writeServeTestFile(t, filepath.Join(root, "selected.txt"), raw)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	proof := domain.IPRuleSourceVersion{SourceID: "upstream-ip", GroupID: "imported-destinations", Format: compiler.IPRuleSourceFormat,
		UpstreamVersion: "approved-source-1", UpstreamDigest: serveTestDigest(raw),
		Prefixes: []netip.Prefix{netip.MustParsePrefix("203.0.113.80/32"), netip.MustParsePrefix("2001:db8:80::1/128")}}
	entry := localRuleSourceImport{SourceID: proof.SourceID, GroupID: proof.GroupID, Format: proof.Format,
		UpstreamVersion: proof.UpstreamVersion, UpstreamDigest: proof.UpstreamDigest, File: "selected.txt", MaximumBytes: 4096,
		Signer: base64.RawURLEncoding.EncodeToString(public), Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, compiler.IPRuleSourceAttestation(tenant, proof)))}
	prepare := func(source localRuleSourceImport) *exec.Cmd {
		t.Helper()
		writeServeTestJSON(t, path, ruleSourceImportConfig{TenantID: tenant, Version: "fixture-ip-source-v1", Root: root, Sources: []localRuleSourceImport{source}})
		return exec.CommandContext(ctx, "/tmp/switchyard", "import-rule-sources", "--config", path)
	}
	output, err := prepare(entry).Output()
	var normalized struct {
		Snapshot      domain.Snapshot
		AddressGroups []importedRuleGroup
	}
	if err != nil || json.Unmarshal(output, &normalized) != nil || len(normalized.AddressGroups) != 1 ||
		len(normalized.AddressGroups[0].Members) != 2 || normalized.Snapshot.Kind != domain.SnapshotSources ||
		normalized.Snapshot.Digest != serveTestDigest(normalized.Snapshot.Content) {
		t.Fatalf("the delivered importer did not produce the complete signed IP set: %v", err)
	}
	inputs.Sources = normalized.Snapshot
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	key := config.ETCD.Root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(tenant)) + "/resources/" +
		base64.RawURLEncoding.EncodeToString([]byte(inputs.ResourceID)) + "/current-compilation-inputs"
	load := func() (int64, string) {
		t.Helper()
		response, err := store.Get(ctx, key)
		if err != nil || len(response.Kvs) != 1 {
			t.Fatal("could not inspect the registered inputs")
		}
		return response.Kvs[0].ModRevision, string(response.Kvs[0].Value)
	}
	revision, registered := load()
	const privateMarker = "isolated-outside-file-content"
	writeServeTestFile(t, filepath.Join(dir, "other-tenant.txt"), []byte(privateMarker))
	if err := os.Symlink("../other-tenant.txt", filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	reject := func(source localRuleSourceImport) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		command := prepare(source)
		command.Stdout, command.Stderr = &stdout, &stderr
		if err := command.Run(); err == nil || stdout.Len() != 0 || stderr.Len() == 0 || strings.Contains(stderr.String(), privateMarker) {
			t.Fatal("a rejected local source leaked input or emitted a partial snapshot")
		}
	}
	for _, name := range []string{"../other-tenant.txt", "escape", "pipe"} {
		bad := entry
		bad.File = name
		reject(bad)
	}
	bad := entry
	bad.MaximumBytes = 2
	reject(bad)
	bad = entry
	bad.Format = "unsupported-format"
	reject(bad)
	bad = entry
	bad.UpstreamDigest = strings.Repeat("f", 64)
	reject(bad)
	bad = entry
	bad.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	reject(bad)
	for _, data := range []string{"# empty upstream list\n", "203.0.113.80\n" + privateMarker + "\n"} {
		writeServeTestFile(t, filepath.Join(root, "invalid.txt"), []byte(data))
		bad := entry
		bad.File, bad.UpstreamDigest, bad.Signer, bad.Signature = "invalid.txt", serveTestDigest([]byte(data)), "", ""
		reject(bad)
	}
	var source domain.IPRuleSourceSnapshot
	if json.Unmarshal(inputs.Sources.Content, &source) != nil || len(source.Sources) != 1 {
		t.Fatal("could not inspect the normalized set")
	}
	operator := filepath.Join(dir, "source-registration-operator.json")
	writeServeTestJSON(t, operator, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	for _, mutate := range []func(*domain.IPRuleSourceSnapshot){
		func(set *domain.IPRuleSourceSnapshot) { set.TenantID = "tenant-b" },
		func(set *domain.IPRuleSourceSnapshot) {
			set.Sources[0].Prefixes[0] = netip.MustParsePrefix("203.0.113.81/32")
		},
	} {
		if json.Unmarshal(inputs.Sources.Content, &source) != nil {
			t.Fatal("could not clone the signed input")
		}
		mutate(&source)
		tampered := inputs
		tampered.Generation++
		tampered.Sources.Content = []byte(testJSON(t, source))
		tampered.Sources.Digest = serveTestDigest(tampered.Sources.Content)
		writeServeTestJSON(t, path, tampered)
		if data, err := exec.CommandContext(ctx, "/tmp/switchyard", "register-compilation-inputs", "--config", operator, "--inputs", path).CombinedOutput(); err == nil || !bytes.Contains(data, []byte("stale-input sources")) {
			t.Fatal("the official compiler registered tampered source content")
		}
	}
	if gotRevision, gotBytes := load(); gotRevision != revision || gotBytes != registered {
		t.Fatal("a rejected refresh changed the last effective input generation")
	}
	t.Log("real import and fenced registration rejected empty, corrupt, oversized, wrong format, bad signature, path traversal, symlink escape, FIFO and foreign or modified signed sources; the old etcd version held")

	var policy map[string]any
	if json.Unmarshal(original, &policy) != nil {
		t.Fatal("could not decode the routed policy")
	}
	policy["addressGroups"] = normalized.AddressGroups
	policy["rules"].([]any)[0].(map[string]any)["match"] = map[string]any{
		"destinationGroups": []map[string]string{{"tenantId": tenant, "groupId": proof.GroupID}},
	}
	output = []byte(testJSON(t, policy))
	policyFile, sourcesFile := filepath.Join(dir, "imported-intent.json"), filepath.Join(dir, "imported-sources.json")
	writeServeTestFile(t, policyFile, output)
	writeServeTestFile(t, sourcesFile, inputs.Sources.Content)
	return routedSourceFixture{inputs: inputs, policy: output, policyFile: policyFile, sourcesFile: sourcesFile}
}

func equivalentUnpinnedIPSource(t *testing.T, raw []byte) []byte {
	t.Helper()
	var policy map[string]any
	if json.Unmarshal(raw, &policy) != nil {
		t.Fatal("could not decode the imported policy")
	}
	groups := policy["addressGroups"].([]any)
	group := groups[0].(map[string]any)
	members := group["members"].([]any)
	nested := map[string]any{"tenantId": group["tenantId"], "id": "same-addresses", "members": []any{members[0]}}
	members[0] = map[string]any{"id": "other-provenance", "group": map[string]any{"tenantId": group["tenantId"], "groupId": nested["id"]}}
	policy["addressGroups"] = append(groups, nested)
	return []byte(testJSON(t, policy))
}

func verifyImportedRoutedExplanation(t *testing.T, ctx context.Context, dir string, raw []byte, planHash string) {
	t.Helper()
	file := filepath.Join(dir, "published-route-to-explain.json")
	writeServeTestFile(t, file, raw)
	args := []string{"explain-plan", "--tenant", "tenant-a", "--plan", file, "--plan-hash", planHash,
		"--node", "router", "--namespace", "test-router", "--interface", "lan", "--subject", "managed"}
	explain := func(source, destination, protocol string) compiler.CompiledTrafficExplanation {
		t.Helper()
		input := append(append([]string{}, args...), "--src", source, "--dst", destination, "--protocol", protocol)
		output, err := exec.CommandContext(ctx, "/tmp/switchyard", input...).Output()
		var got compiler.CompiledTrafficExplanation
		if err != nil || json.Unmarshal(output, &got) != nil || got.PlanHash != planHash || got.DomainAttribution != "unknown" {
			t.Fatalf("selected release returned no usable explanation: %v %s", err, output)
		}
		return got
	}
	for i, row := range [][4]string{
		{"192.0.2.2", "203.0.113.80", "1", "198.51.100.2"},
		{"2001:db8:1::2", "2001:db8:80::1", "58", "2001:db8:2::2"},
	} {
		got := explain(row[0], row[1], row[2])
		if got.Default || got.RuleID != "host-pair" || got.Disposition != domain.ActionRoute ||
			got.Route == nil || got.Route.EgressID != "chosen-exit" || got.Route.Gateway.String() != row[3] ||
			got.Path == nil || len(got.Path.Forward.Selections) != 1 || len(got.Path.Return.Selections) != 1 ||
			got.AddressSources == nil || len(got.AddressSources.Destinations) != 2 ||
			len(got.NativeRules) != 2 || got.NativeRules[0].Hook != "prerouting" || got.NativeRules[0].RuleIndex != i+1 ||
			got.NativeRules[1].Hook != "forward" || got.NativeRules[1].RuleIndex != i+1 {
			t.Fatalf("explanation lost a frozen path, object source, or native mapping: %+v", got)
		}
		for _, source := range got.AddressSources.Destinations {
			if source.Direct || len(source.GroupSources) == 0 {
				t.Fatal("the compiled explanation confused an imported group with a literal policy match")
			}
		}
	}
	blocked := explain("192.0.2.2", "203.0.113.81", "1")
	if !blocked.Default || blocked.Disposition != domain.ActionBlock || blocked.Route != nil || blocked.Path != nil ||
		len(blocked.NativeRules) != 1 || blocked.NativeRules[0].RuleIndex != 3 || blocked.NativeRules[0].Hook != "forward" {
		t.Fatal("the native fallback drop was not explained")
	}
	foreign := append(append([]string{}, args...), "--src", "192.0.2.3", "--dst", "203.0.113.80", "--protocol", "1")
	if out, err := exec.CommandContext(ctx, "/tmp/switchyard", foreign...).Output(); err == nil || len(out) != 0 {
		t.Fatal("the same plan explained a packet from an unproven ingress")
	}
	t.Log("the offline product explained only the published dual-stack paths, frozen group provenance and generated rules for the proven ingress role")
}
