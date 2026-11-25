//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func serveTestRoutedIntervalUpgrade(t *testing.T, ctx context.Context, dir, operator string, config serveConfig, first, second *http.Client,
	inputs domain.CompilationInputs, policy []byte, native nodeRoutedPreparationConfig, previous domain.RoutedPlanPermit,
	operationID string, issue func(domain.RoutedPlanPermit, bool),
) {
	t.Helper()
	waitRoutedPreflight(t, ctx, "source-signed-first")
	old := readServeTestRoutedReceipt(t, "/tmp/routed-source-first.json", 1)
	checkRecordedRoutedReceipt(t, ctx, dir, operator, old, true)
	waitRoutedPreflight(t, ctx, "source-upgrade-bases")
	inputs = updateRoutedNativeBases(t, inputs)
	var observation, intent map[string]any
	if json.Unmarshal(inputs.Inventory.Content, &observation) != nil || json.Unmarshal(policy, &intent) != nil {
		t.Fatal("could not load the frozen source interval snapshots")
	}
	type nextClass struct{ source, destination string }
	nextClasses := []nextClass{{"192.0.2.44", "203.0.113.83"}, {"2001:db8:1::2c", "2001:db8:80::b"}}
	for i, entry := range observation["witnesses"].([]any) {
		witness := entry.(map[string]any)
		next := nextClasses[i]
		sources := witness["sources"].(map[string]any)
		sources["first"] = next.source
		delete(witness, "destinations")
		destination := map[string]any{"first": next.destination, "last": next.destination}
		contexts := witness["path"].(map[string]any)["packetContexts"].([]any)
		out, back := contexts[0].(map[string]any), contexts[1].(map[string]any)
		out["source"], out["destination"], back["source"], back["destination"] = next.source, next.destination, next.destination, next.source
		regions := witness["regions"].(map[string]any)
		forward := regions["forward"].([]any)[0].(map[string]any)["packets"].(map[string]any)
		forward["source"], forward["destination"] = sources, destination
		forward["destinationPorts"] = map[string]int{"first": 8445, "last": 8446}
		backPackets := regions["return"].([]any)[0].(map[string]any)["packets"].(map[string]any)
		backPackets["source"], backPackets["destination"] = destination, sources
	}
	match := intent["rules"].([]any)[0].(map[string]any)["match"].(map[string]any)
	match["sources"] = []string{"192.0.2.44/30", "2001:db8:1::2c/126"}
	match["destinations"] = []string{"203.0.113.83", "2001:db8:80::b"}
	match["destinationPorts"] = []map[string]int{{"first": 8445, "last": 8446}}
	inputs.Inventory.Content = []byte(testJSON(t, observation))
	inputs.Inventory.Digest = serveTestDigest(inputs.Inventory.Content)
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	next := publishRoutedVersion(t, ctx, first, second, inputs, []byte(testJSON(t, intent)), previous, operationID)
	issue(next, true)
	native.Request.OperationID, native.Request.NodeFence, native.Request.ExpectedCurrentRevision = operationID, next.NodeFence, next.ExpectedCurrentRevision
	writeServeTestJSON(t, "/tmp/switchyard-routed-fixture/source-upgrade.json", native)
	writeServeTestFile(t, "/tmp/routed-preflight-source-upgrade-ready", []byte("ready\n"))
	waitRoutedPreflight(t, ctx, "source-upgrade-done")
	actual := readServeTestRoutedReceipt(t, "/tmp/routed-source-second.json", 2)
	checkRecordedRoutedReceipt(t, ctx, dir, operator, actual, true)
	query := "/v1/commit-work?tenantId=" + next.TenantID + "&resourceId=" + next.ReleaseResourceID + "&workId=" + next.ReleaseWorkID
	code, raw := serveTestRequest(t, ctx, second, http.MethodGet, query, nil, false)
	var result v1.GetCommitWorkResponse
	if code != http.StatusOK || protojson.Unmarshal(raw, &result) != nil ||
		result.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED ||
		result.GetRoutedInstallation().GetDesiredRevision() != 2 || actual.Installation.Permit.NodeFence != 2 {
		t.Fatalf("the new range revision did not reach genuine confirmed Work: %d %s", code, raw)
	}
	t.Log("both official replicas published the changed intervals; the signed receipt and Work confirmed revision two")
}
