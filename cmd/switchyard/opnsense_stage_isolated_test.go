//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func opnsenseStageActivationFixture() bool {
	mode := os.Getenv("SWITCHYARD_PF_TEST_STAGE_ACTIVATE")
	return mode == "1" || mode == "follow" || mode == "abort" || mode == "upgrade" || opnsensePowerCutFixture()
}

func opnsensePowerCutFixture() bool {
	mode := os.Getenv("SWITCHYARD_PF_TEST_STAGE_ACTIVATE")
	return mode == "power-cut" || mode == "power-cut-conflict"
}

func verifyOPNsenseGuestStagedReturn(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	browser, peer *http.Client, inputs domain.CompilationInputs, rule domain.OPNsenseFilterRule, traffic pfReleaseTraffic,
) {
	t.Helper()
	var snapshots []domain.Snapshot
	if readAuthorizeInput("/tmp/mixed-inputs.json", &snapshots, 200<<10) != nil {
		t.Fatal("the disposable Linux blocking scope is missing")
	}
	for _, snapshot := range snapshots {
		var mixed struct {
			Linux json.RawMessage `json:"linux"`
		}
		switch snapshot.Kind {
		case domain.SnapshotInventory, domain.SnapshotCapabilities:
			if json.Unmarshal(snapshot.Content, &mixed) != nil || len(mixed.Linux) == 0 {
				t.Fatal("invalid Linux side of the mixed fixture")
			}
			mixed.Linux = bytes.ReplaceAll(mixed.Linux, []byte(`"tenant"`), []byte(`"tenant-a"`))
		}
		switch snapshot.Kind {
		case domain.SnapshotInventory:
			var linux map[string]json.RawMessage
			if json.Unmarshal(mixed.Linux, &linux) != nil {
				t.Fatal("invalid Linux inventory fixture")
			}
			linux["witnesses"] = json.RawMessage("[]")
			linux["ingress"] = bytes.ReplaceAll(linux["ingress"], []byte("192.0.2.42"), []byte("192.0.2.80"))
			inputs.Inventory.Content = []byte(testJSON(t, map[string]any{"schemaVersion": compiler.MixedRouteInventorySchemaV2,
				"linux": linux, "opnsense": json.RawMessage(inputs.Inventory.Content)}))
			inputs.Inventory.Digest = serveTestDigest(inputs.Inventory.Content)
		case domain.SnapshotCapabilities:
			inputs.Capabilities.Content = []byte(testJSON(t, map[string]any{"schemaVersion": compiler.MixedRouteCapabilitiesSchemaV2,
				"linux": mixed.Linux, "opnsense": json.RawMessage(inputs.Capabilities.Content)}))
			inputs.Capabilities.Digest = serveTestDigest(inputs.Capabilities.Content)
		}
	}
	registerServeCompilationInputs(t, ctx, dir, config, inputs)
	activating := opnsenseStageActivationFixture()
	egressID := "egress-a"
	if activating {
		egressID = "egress-b"
	}
	candidate := []byte(testJSON(t, map[string]any{"schemaVersion": "switchyard.intent.v1", "tenantId": pfReleaseTenant,
		"defaultAction": map[string]any{"kind": "block"}, "addressGroups": []any{},
		"rules": []map[string]any{{"id": "pf-staged", "order": 10, "match": map[string]any{
			"sources":      []string{netip.PrefixFrom(rule.Source, rule.Source.BitLen()).String()},
			"destinations": []string{netip.PrefixFrom(rule.Destination, rule.Destination.BitLen()).String()},
			"protocols":    []uint16{traffic.protocol}, "destinationPorts": []map[string]uint16{{"first": rule.DestinationPort, "last": rule.DestinationPort}},
		}, "action": map[string]any{"kind": "route", "egress": egressID}}},
	}))
	candidate64 := base64.StdEncoding.EncodeToString(candidate)
	var hash string
	for _, client := range []*http.Client{browser, peer} {
		query := []byte(testJSON(t, map[string]any{"tenantId": pfReleaseTenant, "resourceId": "policy", "candidate": candidate64, "createIfAbsent": true}))
		code, body := serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:preview", query, true)
		if code == http.StatusServiceUnavailable && bytes.Contains(body, []byte(`"PREVIEW_UNAVAILABLE"`)) {
			t.Log("native stage preview temporarily unavailable; repeating the same read-only preview once")
			code, body = serveTestRequest(t, ctx, client, http.MethodPost, "/v1/intent:preview", query, true)
		}
		var preview v1.PreviewIntentResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &preview) != nil || len(preview.PlanHash) != 64 ||
			hash != "" && hash != preview.PlanHash {
			t.Fatalf("official native v2 preview returned %d: %s", code, body)
		}
		hash = preview.PlanHash
	}
	submit := []byte(testJSON(t, map[string]any{"tenantId": pfReleaseTenant, "resourceId": "policy", "createIfAbsent": true,
		"requestId": "pf-stage-return", "idempotencyKey": "pf-stage-return", "intentJson": candidate64, "planHash": hash}))
	code, body := serveTestRequest(t, ctx, peer, http.MethodPost, "/v1/intent:submit", submit, true)
	var publication v1.SubmitIntentResponse
	if code != http.StatusOK || protojson.Unmarshal(body, &publication) != nil || publication.Revision != 1 {
		t.Fatalf("native v2 intent commit returned %d: %s", code, body)
	}
	query := "?tenantId=" + pfReleaseTenant + "&resourceId=policy&workId=" + publication.WorkId
	code, body = serveTestRequest(t, ctx, browser, http.MethodGet, "/v1/commit-work/artifact"+query, nil, false)
	var artifact v1.GetCommitWorkArtifactResponse
	if code != http.StatusOK || protojson.Unmarshal(body, &artifact) != nil || artifact.PlanHash != hash {
		t.Fatalf("native v2 publication did not expose its exact artifact: %d %s", code, body)
	}
	scope := domain.NodeRecoveryScope{TenantID: pfReleaseTenant, NodeID: pfReleaseNode, NamespaceID: pfReleaseScope}
	encoded := base64.RawURLEncoding.EncodeToString
	serveTestNodeACL(t, ctx, authority, "recovery", config.Recovery.HeadKey, config.Recovery.HeadKey+"/epochs/"+encoded([]byte(config.Recovery.Epoch)))
	serveTestNodeACL(t, ctx, intent, "intent", config.ETCD.Root+"/authority/writer-head")
	operator := filepath.Join(dir, "stage-return-authority.json")
	input := filepath.Join(dir, "stage-return-input.json")
	writeServeTestJSON(t, operator, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	run := func(command string, value any, target any) {
		t.Helper()
		writeServeTestJSON(t, input, value)
		data, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", operator, "--input", input).CombinedOutput()
		if err != nil || json.Unmarshal(data, target) != nil {
			t.Fatalf("formal %s failed: %v (%s)", command, err, data)
		}
	}
	var assignment domain.RouteStageAssignment
	run("assign-route-stages", routeStageAssignRequest{scope, "opnsense", domain.RouteStageRelease{
		ResourceID: "policy", WorkID: publication.WorkId, Revision: publication.Revision, InputGeneration: inputs.Generation,
		PlanHash: hash, ArtifactDigest: artifact.ArtifactDigest,
	}}, &assignment)
	var permit, egressPermit, ingressPermit domain.RouteStagePermit
	run("issue-route-stage", routeStageIssueRequest{assignment, domain.PrepareEgress, "pf-native-egress", 90}, &egressPermit)
	run("issue-route-stage", routeStageIssueRequest{assignment, domain.PrepareReturn, "pf-native-return", 90}, &permit)
	guarded := os.Getenv("SWITCHYARD_PF_TEST_GUARDED") == "1"
	if guarded {
		run("issue-route-stage", routeStageIssueRequest{assignment, domain.ProtectIngress, "pf-native-protect", 90}, &ingressPermit)
	}
	writeServeTestJSON(t, pfGuestRequest, permit)
	waitServeTestWithin(t, ctx, nil, 42*time.Second, "native OPNsense stage result", func() bool {
		_, err := os.Stat(pfGuestResult)
		return err == nil
	})
	var signed domain.SignedRouteStageReceipt
	if readAuthorizeInput(pfGuestResult, &signed, 32<<10) != nil || !signed.Receipt.Permit.Equal(permit) {
		t.Fatal("native node sent a different stage receipt")
	}
	checkPrefix := config.ETCD.Root + "/tenants/" + encoded([]byte(scope.TenantID)) + "/nodes/" + encoded([]byte(scope.NodeID)) +
		"/namespaces/" + encoded([]byte(scope.NamespaceID)) + "/route-stages/"
	egress, err := intent.Get(ctx, checkPrefix+"ready/"+encoded([]byte(egressPermit.Target.StepID)))
	var measuredEgress domain.SignedRouteStageReceipt
	if err != nil || len(egress.Kvs) != 1 || json.Unmarshal(egress.Kvs[0].Value, &measuredEgress) != nil ||
		!measuredEgress.Receipt.Permit.Equal(egressPermit) || measuredEgress.Receipt.ObservationDigest == signed.Receipt.ObservationDigest {
		t.Fatal("native PF egress did not record its own exact readiness")
	}
	following := os.Getenv("SWITCHYARD_PF_TEST_STAGE_FOLLOW") == "1"
	validSampleCount := func(actual, direct int64) bool {
		if following {
			return actual > direct
		}
		return actual == direct
	}
	if following {
		rows, err := intent.Get(ctx, checkPrefix+"observations/"+encoded([]byte(egressPermit.Target.StepID)))
		var sample domain.SignedRouteStageObservation
		if err != nil || len(rows.Kvs) != 1 || rows.Kvs[0].Version < 2 ||
			json.Unmarshal(rows.Kvs[0].Value, &sample) != nil || !sample.Observation.Matches(measuredEgress) {
			t.Fatal("unattended OPNsense did not reobserve the exact egress")
		}
	}
	if guarded {
		rows, err := intent.Txn(ctx).Then(
			clientv3.OpGet(checkPrefix+"ready/"+encoded([]byte(ingressPermit.Target.StepID))),
			clientv3.OpGet(checkPrefix+"observations/"+encoded([]byte(ingressPermit.Target.StepID))),
		).Commit()
		if err != nil {
			t.Fatal(err)
		}
		ready := rows.Responses[0].GetResponseRange().Kvs
		samples := rows.Responses[1].GetResponseRange().Kvs
		var observedBoundary domain.SignedRouteStageReceipt
		var refreshedBoundary domain.SignedRouteStageObservation
		expected := int64(1)
		if activating {
			expected++
		}
		if len(ready) != 1 || ready[0].Version != 1 || len(samples) != 1 || !validSampleCount(samples[0].Version, expected) ||
			samples[0].ModRevision <= ready[0].ModRevision ||
			json.Unmarshal(ready[0].Value, &observedBoundary) != nil || json.Unmarshal(samples[0].Value, &refreshedBoundary) != nil ||
			!observedBoundary.Receipt.Permit.Equal(ingressPermit) || !refreshedBoundary.Observation.Matches(observedBoundary) {
			t.Fatal("native PF ingress protection was not confirmed and renewed under its exact stage")
		}
	}
	history, err := intent.Get(ctx, checkPrefix+"receipts/"+encoded([]byte(permit.OperationID)))
	ready, readyErr := intent.Get(ctx, checkPrefix+"ready/"+encoded([]byte(permit.Target.StepID)))
	if err != nil || readyErr != nil || len(history.Kvs) != 1 || len(ready.Kvs) != 1 ||
		history.Kvs[0].ModRevision != ready.Kvs[0].ModRevision || strings.TrimSpace(string(history.Kvs[0].Value)) != testJSON(t, signed) {
		t.Fatal("the native signed return was not recorded atomically with readiness")
	}
	observed, err := intent.Get(ctx, checkPrefix+"observations/"+encoded([]byte(permit.Target.StepID)))
	var sample domain.SignedRouteStageObservation
	if err != nil || len(observed.Kvs) != 1 || !validSampleCount(observed.Kvs[0].Version, 2) || observed.Kvs[0].ModRevision <= ready.Kvs[0].ModRevision ||
		json.Unmarshal(observed.Kvs[0].Value, &sample) != nil || !sample.Observation.Matches(signed) {
		t.Fatal("native refresh did not retain the immutable result alongside both signed readiness samples")
	}
	for _, client := range []*http.Client{browser, peer} {
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
		var response v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &response) != nil || response.PlanHash != hash ||
			response.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION {
			t.Fatalf("a native prepared stage changed the mixed installation waterline: %d %s", code, body)
		}
	}
	t.Logf("real OPNsense PrepareReturn measured, persisted and signed native FIB state for v2 %s through formal mTLS; Work stayed awaiting", hash)
	if following {
		t.Log("actual OPNsense follower reobserved egress, return and ingress protection through an official Work replica using the retained native journals")
	}
	if !activating {
		return
	}
	var activation domain.RouteStagePermit
	abort := os.Getenv("SWITCHYARD_PF_TEST_STAGE_ACTIVATE") == "abort"
	powerCut := opnsensePowerCutFixture()
	seconds := uint32(90)
	if abort || powerCut {
		seconds = 24
	}
	run("issue-route-stage", routeStageIssueRequest{assignment, domain.ActivateIngress, "pf-native-activate", seconds}, &activation)
	if os.Getenv("SWITCHYARD_PF_TEST_ROUTE_GUARD") == "1" {
		local := compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: assignment.Scope.NodeID, NamespaceID: assignment.Scope.NamespaceID}, Platform: compiler.RoutePlatformOPNsense}
		projection, err := compiler.ProjectStagedRouteNodeArtifact(artifact.Artifact, assignment.Scope.TenantID, local, hash)
		if err != nil {
			t.Fatal(err)
		}
		writeServeTestJSON(t, "/tmp/pf-guard-executor-inputs.json", map[string]any{"projection": projection})
	}
	writeServeTestJSON(t, "/tmp/pf-stage-activate-request.json", activation)
	activated := "/tmp/pf-stage-activate-result.json"
	maximum := 42 * time.Second
	if os.Getenv("SWITCHYARD_PF_TEST_ROUTE_GUARD") == "1" {
		maximum = 100 * time.Second
	}
	if abort {
		maximum = 48 * time.Second
	}
	if powerCut {
		maximum = 125 * time.Second
	}
	waitServeTestWithin(t, ctx, nil, maximum, "native OPNsense activation result", func() bool {
		_, err := os.Stat(activated)
		return err == nil
	})
	if powerCut {
		verifyOPNsenseUnsealedStageRecovery(t, ctx, intent, checkPrefix, activated, hash, query, activation, browser, peer)
		return
	}
	if abort {
		verifyOPNsenseUnsealedStageRecovery(t, ctx, intent, checkPrefix, activated, hash, query, activation, browser, peer)
		writeServeTestJSON(t, "/tmp/pf-stage-recovery-checked", true)
		waitServeTestWithin(t, ctx, nil, 24*time.Second, "OPNsense restored management and refreshed prerequisites", func() bool {
			_, err := os.Stat("/tmp/pf-stage-renewal-ready")
			return err == nil
		})
		var renewed domain.RouteStagePermit
		run("issue-route-stage", routeStageIssueRequest{assignment, domain.ActivateIngress, "pf-native-activate-retry", 65}, &renewed)
		if renewed.AttemptFence != activation.AttemptFence+1 || renewed.Target != activation.Target || renewed.Assignment != assignment {
			t.Fatal("recovery did not lead to a fenced retry of the exact same frozen target")
		}
		writeServeTestJSON(t, "/tmp/pf-stage-renewed-activation.json", renewed)
		activation, activated = renewed, "/tmp/pf-stage-renewed-result.json"
		waitServeTestWithin(t, ctx, nil, 30*time.Second, "native OPNsense successor attempt result", func() bool {
			_, err := os.Stat(activated)
			return err == nil
		})
	}
	var installed domain.SignedRouteStageReceipt
	if readAuthorizeInput(activated, &installed, 32<<10) != nil || !installed.Receipt.Permit.Equal(activation) {
		t.Fatal("native OPNsense activation proof did not match the assigned permit")
	}
	rows, err := intent.Txn(ctx).Then(
		clientv3.OpGet(checkPrefix+"ready/"+encoded([]byte(activation.Target.StepID))),
		clientv3.OpGet(checkPrefix+"receipts/"+encoded([]byte(activation.OperationID))),
		clientv3.OpGet(checkPrefix+"observations/"+encoded([]byte(activation.Target.StepID))),
	).Commit()
	if err != nil {
		t.Fatal(err)
	}
	active := rows.Responses[0].GetResponseRange().Kvs
	journal := rows.Responses[1].GetResponseRange().Kvs
	fresh := rows.Responses[2].GetResponseRange().Kvs
	var measured domain.SignedRouteStageObservation
	if len(active) != 1 || len(journal) != 1 || len(fresh) != 1 || active[0].Version != 1 || journal[0].Version != 1 ||
		active[0].ModRevision != journal[0].ModRevision || fresh[0].ModRevision <= active[0].ModRevision ||
		string(active[0].Value) != string(journal[0].Value) || string(active[0].Value) != testJSON(t, installed) ||
		json.Unmarshal(fresh[0].Value, &measured) != nil || !measured.Observation.Matches(installed) {
		t.Fatal("activation proof and fresh measurement did not survive exact replay across both Work replicas")
	}
	if os.Getenv("SWITCHYARD_PF_TEST_STAGE_ACTIVATE") == "follow" && fresh[0].Version < 2 {
		t.Fatal("the restarted OPNsense follower did not renew the installed stage observation")
	}
	for _, client := range []*http.Client{browser, peer} {
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
		var response v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &response) != nil || response.PlanHash != hash ||
			response.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL {
			t.Fatalf("single native OPNsense activation should leave the mixed installation partial: %d %s", code, body)
		}
	}
	t.Logf("real OPNsense ActivateIngress switched the scoped TCP path for v2 %s, reported through both Work replicas and kept the Linux scope awaiting", hash)
	if abort {
		t.Log("OPNsense installed the same frozen target under a new attempt fence after scoped watchdog recovery")
	}
	if os.Getenv("SWITCHYARD_PF_TEST_STAGE_ACTIVATE") == "upgrade" {
		verifyOPNsenseStageRevisions(t, ctx, dir, config, intent, browser, peer, inputs, candidate, assignment.Release, traffic, run)
	}
}
