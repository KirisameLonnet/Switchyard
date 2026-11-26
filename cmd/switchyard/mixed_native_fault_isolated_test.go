//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/domain"
)

func mixedStagePrefix(root string, scope domain.NodeRecoveryScope) string {
	encode := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	return root + "/tenants/" + encode(scope.TenantID) + "/nodes/" + encode(scope.NodeID) +
		"/namespaces/" + encode(scope.NamespaceID) + "/route-stages/"
}

func verifyMixedFirstReceiptGap(t *testing.T, ctx context.Context, config serveConfig, intent *clientv3.Client, first, second *http.Client,
	query string, release domain.RouteStageRelease, fault string,
) domain.RouteStagePermit {
	t.Helper()
	var permit domain.RouteStagePermit
	waitServeTestWithin(t, ctx, nil, 55*time.Second, "native write at the killed node with no first receipt", func() bool {
		return readAuthorizeInput("/tmp/mixed-unsigned-activation.json", &permit, 32<<10) == nil
	})
	awaiting := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION
	confirmed := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
	scope, phase, pfPhase := mixedPFScope, awaiting, awaiting
	if fault == "linux-unsigned" {
		scope, phase, pfPhase = mixedLinuxScope, v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_PARTIAL, confirmed
	}
	if !permit.ValidAt(time.Now()) || permit.Assignment.Release != release || permit.Target.Scope != scope ||
		permit.Target.Stage != domain.ActivateIngress || permit.AttemptFence != 1 {
		t.Fatal("the interrupted native checkpoint did not bind the first formal activation")
	}
	root := mixedStagePrefix(config.ETCD.Root, scope)
	encode := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	rows, err := intent.Txn(ctx).Then(
		clientv3.OpGet(root+"current/"+encode(permit.Target.StepID)),
		clientv3.OpGet(root+"receipts/"+encode(permit.OperationID)),
		clientv3.OpGet(root+"activated"),
	).Commit()
	if err != nil || len(rows.Responses) != 3 {
		t.Fatalf("could not read the interrupted activation: %v", err)
	}
	current := rows.Responses[0].GetResponseRange().Kvs
	var stored struct{ Permit domain.RouteStagePermit }
	if len(current) != 1 || json.Unmarshal(current[0].Value, &stored) != nil || !stored.Permit.Equal(permit) ||
		rows.Responses[1].GetResponseRange().Count != 0 || rows.Responses[2].GetResponseRange().Count != 0 {
		t.Fatal("the authority recorded an installation or replaced the interrupted permit without a signature")
	}
	if fault == "opnsense-unsigned" {
		linuxRoot := mixedStagePrefix(config.ETCD.Root, mixedLinuxScope)
		linux, err := intent.Get(ctx, linuxRoot+"current/", clientv3.WithPrefix(), clientv3.WithLimit(5))
		if err != nil || len(linux.Kvs) != 3 {
			t.Fatalf("the unsigned downstream must leave only Linux preparation permits: %v", err)
		}
		for _, row := range linux.Kvs {
			if json.Unmarshal(row.Value, &stored) != nil || stored.Permit.Target.Stage == domain.ActivateIngress {
				t.Fatal("the coordinator issued upstream activation without the PF signature")
			}
		}
	}
	check := func(phase, pfPhase v1.RoutedInstallationPhase) {
		for _, client := range []*http.Client{first, second} {
			waitServeTestWithin(t, ctx, nil, 5*time.Second, "replica to report the real unsigned scope", func() bool {
				code, raw := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
				var response v1.GetCommitWorkResponse
				if code != http.StatusOK || protojson.Unmarshal(raw, &response) != nil || response.GetWorkId() != release.WorkID || response.GetPlanHash() != release.PlanHash {
					return false
				}
				status := response.GetRoutedInstallation()
				nodes := status.GetNodes()
				return status.GetPhase() == phase && len(nodes) == 2 && nodes[0].GetNodeId() == mixedLinuxScope.NodeID &&
					nodes[0].GetPhase() == awaiting && nodes[0].GetConfirmedRevision() == 0 && nodes[1].GetNodeId() == mixedPFScope.NodeID &&
					nodes[1].GetPhase() == pfPhase
			})
		}
	}
	check(phase, pfPhase)
	t.Logf("both replicas reported %s with %s unconfirmed after native write, permit revision=%d operation=%s expires=%s", phase, scope.NodeID,
		current[0].CreateRevision, permit.OperationID, permit.ExpiresAt)
	writeServeTestFile(t, "/tmp/mixed-unsigned-checked", []byte("checked\n"))
	if fault == "opnsense-unsigned" {
		expiry, err := time.Parse(time.RFC3339Nano, permit.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		timer := time.NewTimer(time.Until(expiry))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		unknown := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_UNKNOWN
		check(unknown, unknown)
		t.Logf("both Work replicas reported unknown after unsigned PF permit %s expired", permit.OperationID)
		writeServeTestFile(t, "/tmp/mixed-unsigned-expired", []byte("expired\n"))
	}
	return permit
}
