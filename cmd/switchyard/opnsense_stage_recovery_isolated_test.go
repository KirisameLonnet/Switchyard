//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func verifyOPNsenseUnsealedStageRecovery(t *testing.T, ctx context.Context, intent *clientv3.Client, prefix, resultPath, hash, query string,
	activate domain.RouteStagePermit, browser, peer *http.Client,
) {
	t.Helper()
	var outcome struct {
		StepID                string `json:"stepId"`
		Phase                 string `json:"phase"`
		BootBefore            int64  `json:"bootBefore,omitempty"`
		BootAfter             int64  `json:"bootAfter,omitempty"`
		IndependentRule       string `json:"preservedRuleUUID,omitempty"`
		ManagementUnavailable bool   `json:"managementUnavailable,omitempty"`
		OwnedConflict         bool   `json:"ownedConflict,omitempty"`
		CheckpointSHA256      string `json:"checkpointSha256,omitempty"`
	}
	wantPhase := "restored"
	if os.Getenv("SWITCHYARD_PF_TEST_STAGE_ACTIVATE") == "power-cut-conflict" {
		wantPhase = "conflict"
	}
	if readAuthorizeInput(resultPath, &outcome, 8<<10) != nil || outcome.StepID != activate.Target.StepID || outcome.Phase != wantPhase ||
		wantPhase == "conflict" && !outcome.OwnedConflict {
		t.Fatal("the isolated appliance did not restore the exact unsealed stage")
	}
	if opnsensePowerCutFixture() &&
		(outcome.BootBefore <= 0 || outcome.BootAfter <= outcome.BootBefore || !outcome.ManagementUnavailable ||
			!domain.ValidOPNsenseRuleScope(outcome.IndependentRule, "fixture", "SWY_PACKET_A")) {
		t.Fatal("whole-appliance recovery did not prove a new boot, management loss and preserved independent native rule")
	}
	if opnsensePowerCutFixture() {
		var before struct {
			StepID           string `json:"stepId"`
			CheckpointSHA256 string `json:"checkpointSha256"`
			BootBefore       int64  `json:"bootBefore"`
			Phase            string `json:"phase"`
			ConfigSHA256     string `json:"configSha256"`
		}
		if readAuthorizeInput("/tmp/pf-power-cut-before.json", &before, 8<<10) != nil || before.StepID != outcome.StepID ||
			before.BootBefore != outcome.BootBefore || before.Phase != "verified-unsigned" || len(before.ConfigSHA256) != 64 ||
			len(before.CheckpointSHA256) != 64 || outcome.CheckpointSHA256 != before.CheckpointSHA256 {
			t.Fatal("cold boot changed the unsigned activation checkpoint bytes")
		}
	}
	encoded := base64.RawURLEncoding.EncodeToString
	ledger, err := intent.Txn(ctx).Then(
		clientv3.OpGet(prefix+"ready/"+encoded([]byte(activate.Target.StepID))),
		clientv3.OpGet(prefix+"receipts/"+encoded([]byte(activate.OperationID))),
		clientv3.OpGet(prefix+"activated"),
	).Commit()
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range ledger.Responses {
		if len(result.GetResponseRange().Kvs) != 0 {
			t.Fatal("the killed OPNsense node published an installation receipt or watermark")
		}
	}
	wantWorkPhase := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	checkExpiredReadiness := opnsensePowerCutFixture() || os.Getenv("SWITCHYARD_PF_TEST_STAGE_ACTIVATE") == "abort"
	if checkExpiredReadiness {
		wantWorkPhase = v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN
		for _, prerequisite := range activate.Prerequisites {
			row, err := intent.Get(ctx, prefix+"observations/"+encoded([]byte(prerequisite.Identity.StepID)))
			var sample domain.SignedRouteStageObservation
			if err != nil || len(row.Kvs) != 1 || json.Unmarshal(row.Kvs[0].Value, &sample) != nil ||
				!sample.Observation.Valid() || sample.Observation.Target != prerequisite.Identity {
				t.Fatal("cold boot lost the original prerequisite observation")
			}
			observed, err := time.Parse(time.RFC3339Nano, sample.Observation.ObservedAt)
			if err != nil || time.Since(observed) <= 30*time.Second {
				t.Fatal("cold boot did not outlast the prerequisite readiness window")
			}
		}
	}
	for _, client := range []*http.Client{browser, peer} {
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &work) != nil || work.PlanHash != hash ||
			work.GetRoutedInstallation().GetPhase() != wantWorkPhase {
			t.Fatalf("unsealed recovery did not retain the expected Work state %s: %d %s", wantWorkPhase, code, body)
		}
		if checkExpiredReadiness {
			state := work.GetRoutedInstallation()
			if state.DesiredRevision != activate.Assignment.Release.Revision || len(state.Nodes) != 2 {
				t.Fatal("cold boot changed the frozen desired scope")
			}
			foundPF := false
			for _, node := range state.Nodes {
				wantNodePhase := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
				if node.NodeId == pfReleaseNode && node.NamespaceId == pfReleaseScope {
					foundPF, wantNodePhase = true, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN
				}
				if node.Phase != wantNodePhase || node.ConfirmedRevision != 0 || node.ObservedDigest != "" || node.ConflictReason != "" {
					t.Fatalf("cold boot invented installation or conflict confirmation: %v", node)
				}
			}
			if !foundPF {
				t.Fatal("cold boot lost the OPNsense scope")
			}
		}
	}
	t.Logf("native PF stage %s was killed after native verification but before signing, recovery phase=%s with management offline and Work=%s without an installation receipt", hash, outcome.Phase, wantWorkPhase)
	if outcome.BootAfter != 0 {
		t.Logf("real OPNsense cold boot advanced %d -> %d, retained independent rule %s and recovered the exact unsigned batch with management unavailable", outcome.BootBefore, outcome.BootAfter, outcome.IndependentRule)
	}
}
