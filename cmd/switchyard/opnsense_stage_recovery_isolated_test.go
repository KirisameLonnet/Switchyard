//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"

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
		StepID string `json:"stepId"`
		Phase  string `json:"phase"`
	}
	if readAuthorizeInput(resultPath, &outcome, 8<<10) != nil || outcome.StepID != activate.Target.StepID || outcome.Phase != "restored" {
		t.Fatal("the isolated appliance did not restore the exact unsealed stage")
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
	for _, client := range []*http.Client{browser, peer} {
		code, body := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
		var work v1.GetCommitWorkResponse
		if code != http.StatusOK || protojson.Unmarshal(body, &work) != nil || work.PlanHash != hash ||
			work.GetRoutedInstallation().GetPhase() != v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION {
			t.Fatalf("unsealed recovery promoted the mixed Work: %d %s", code, body)
		}
	}
	t.Logf("native PF stage %s was killed after native verification but before signing, restored the scoped gateway with management offline and retained awaiting Work", hash)
}
