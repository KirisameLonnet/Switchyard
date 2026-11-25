//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"

	"switchyard/internal/domain"
)

func verifyRoutedSNATRejections(t *testing.T, ctx context.Context, dir, operator string, inputs domain.CompilationInputs) {
	t.Helper()
	register := func(label string, change func(map[string]any), diagnostic string) {
		t.Helper()
		var inventory map[string]any
		if err := json.Unmarshal(inputs.Inventory.Content, &inventory); err != nil {
			t.Fatal(err)
		}
		change(inventory)
		invalid := inputs
		invalid.Inventory.Content = []byte(testJSON(t, inventory))
		invalid.Inventory.Digest = serveTestDigest(invalid.Inventory.Content)
		file := filepath.Join(dir, label+"-inputs.json")
		writeServeTestJSON(t, file, invalid)
		out, err := exec.CommandContext(ctx, "/tmp/switchyard", "register-compilation-inputs", "--config", operator, "--inputs", file).CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte(diagnostic)) {
			t.Fatalf("%s registration did not fail with %s: %v (%s)", label, diagnostic, err, out)
		}
	}
	register("foreign-nat", func(inventory map[string]any) {
		path := inventory["witnesses"].([]any)[0].(map[string]any)["path"].(map[string]any)
		path["natLeases"].([]any)[0].(map[string]any)["tenantId"] = "tenant-b"
	}, "unreachable-path")
	register("irreversible-nat", func(inventory map[string]any) {
		path := inventory["witnesses"].([]any)[0].(map[string]any)["path"].(map[string]any)
		delete(path["returnHops"].([]any)[1].(map[string]any), "natLeaseId")
	}, "address translation has no matching NAT lease")
	register("merged-nat-identities", func(inventory map[string]any) {
		witnesses := inventory["witnesses"].([]any)
		raw := bytes.ReplaceAll([]byte(testJSON(t, witnesses[0])), []byte("192.0.2.2"), []byte("192.0.2.4"))
		var duplicate map[string]any
		if err := json.Unmarshal(raw, &duplicate); err != nil {
			t.Fatal(err)
		}
		duplicate["subjectId"] = "second-role"
		inventory["witnesses"] = append(witnesses, duplicate)
		inventory["ingress"] = append(inventory["ingress"].([]any), map[string]any{
			"tenantId": "tenant-a", "subjectId": "second-role", "nodeId": "router", "namespaceId": "test-router",
			"interface": "lan", "sources": []string{"192.0.2.4/32"},
		})
	}, "ambiguous-identity")
	t.Log("formal observation registration rejected a foreign NAT lease, loss of the inverse translation and the same translated address for distinct ingress roles")
}
