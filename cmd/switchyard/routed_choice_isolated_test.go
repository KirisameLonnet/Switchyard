//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func serveTestRoutedChoice(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, first, second *http.Client,
	inputs domain.CompilationInputs, policy []byte, native nodeRoutedPreparationConfig, previous domain.RoutedPlanPermit,
	fallbackOperation, blockedOperation string, issue func(domain.RoutedPlanPermit, bool),
) {
	t.Helper()
	waitRoutedPreflight(t, ctx, "choice-primary")
	confirmed := readServeTestRoutedReceipt(t, "/tmp/choice-primary.json", 1)
	checkRecordedRoutedReceipt(t, ctx, dir, operator, confirmed, true)
	for _, stage := range []struct {
		name, operation, receipt string
		backup                   bool
		leases                   []string
	}{
		{"choice-fallback", fallbackOperation, "choice-backup", true, []string{"alt-v4", "alt-v6"}},
		{"choice-blocked", blockedOperation, "choice-final", false, []string{}},
	} {
		waitRoutedPreflight(t, ctx, stage.name+"-bases")
		inputs = updateRoutedNativeBases(t, inputs)
		inputs = choiceRoutedInputs(t, inputs, stage.backup)
		registerServeCompilationInputs(t, ctx, dir, config, inputs)
		next := publishRoutedVersion(t, ctx, first, second, inputs, policy, previous, stage.operation)
		next.Leases.Egresses = stage.leases
		issue(next, true)
		native.Request.OperationID, native.Request.NodeFence, native.Request.ExpectedCurrentRevision = next.OperationID, next.NodeFence, next.ExpectedCurrentRevision
		native.Request.Leases = next.Leases
		writeServeTestJSON(t, "/tmp/switchyard-routed-fixture/"+stage.name+".json", native)
		writeServeTestFile(t, "/tmp/routed-preflight-"+stage.name+"-ready", []byte("ready\n"))
		waitRoutedPreflight(t, ctx, stage.receipt)
		confirmed = readServeTestRoutedReceipt(t, "/tmp/"+stage.receipt+".json", next.TargetRevision)
		checkRecordedRoutedReceipt(t, ctx, dir, operator, confirmed, true)
		workPath := "/v1/commit-work?tenantId=" + next.TenantID + "&resourceId=" + next.ReleaseResourceID + "&workId=" + next.ReleaseWorkID
		code, raw := serveTestRequest(t, ctx, second, http.MethodGet, workPath, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(raw, &work) != nil ||
			work.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED ||
			work.GetRoutedInstallation().GetDesiredRevision() != next.TargetRevision {
			t.Fatalf("official Work could not confirm the tested choice: %d %s", code, raw)
		}
		previous = next
	}
	t.Log("official preview, submit and Work confirmed primary, ordered alternate and explicit block with different immutable PlanHash values")
}

func choiceRoutedInputs(t *testing.T, inputs domain.CompilationInputs, backup bool) domain.CompilationInputs {
	t.Helper()
	var capabilities, inventory map[string]any
	if json.Unmarshal(inputs.Capabilities.Content, &capabilities) != nil || json.Unmarshal(inputs.Inventory.Content, &inventory) != nil {
		t.Fatal("unable to read frozen availability and path evidence")
	}
	node := capabilities["nodes"].([]any)[0].(map[string]any)
	for _, row := range node["egresses"].([]any) {
		egress := row.(map[string]any)
		if egress["id"] == "chosen-exit" || !backup {
			egress["state"] = "unavailable"
		}
	}
	if backup {
		replace := strings.NewReplacer(`"chosen-exit"`, `"backup-exit"`, `"table-101"`, `"table-102"`, `"chosen"`, `"fallback"`,
			`"peer_chosen"`, `"peer_fallback"`, `"198.51.100.2"`, `"198.51.100.10"`, `"198.51.100.1"`, `"198.51.100.9"`,
			`"198.51.100.0/30"`, `"198.51.100.8/30"`, `"2001:db8:2::2"`, `"2001:db8:3::2"`, `"2001:db8:2::1"`, `"2001:db8:3::1"`,
			`"2001:db8:2::/64"`, `"2001:db8:3::/64"`)
		inputs.Inventory.Content = []byte(replace.Replace(string(inputs.Inventory.Content)))
	} else {
		inventory["witnesses"] = []any{}
		inputs.Inventory.Content = []byte(testJSON(t, inventory))
	}
	inputs.Inventory.Digest = serveTestDigest(inputs.Inventory.Content)
	inputs.Capabilities.Content = []byte(testJSON(t, capabilities))
	inputs.Capabilities.Digest = serveTestDigest(inputs.Capabilities.Content)
	return inputs
}
