//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func verifyMixedAutomatic(t *testing.T, ctx context.Context, dir string, config serveConfig, store *clientv3.Client, signers mixedReleaseSigners,
	linuxExpected domain.RoutedPlanPermit, pfExpected domain.OPNsensePlanPermit,
) {
	t.Helper()
	encode := func(id string) string { return base64.RawURLEncoding.EncodeToString([]byte(id)) }
	tenant := config.ETCD.Root + "/tenants/" + encode(linuxExpected.TenantID)
	prefix := func(scope domain.NodeRecoveryScope) string {
		return tenant + "/nodes/" + encode(scope.NodeID) + "/namespaces/" + encode(scope.NamespaceID)
	}
	pfKey := prefix(pfExpected.NodeRecoveryScope)
	linuxKey := prefix(linuxExpected.RecoveryScope())
	const pfSpecial = "/opnsense-current"
	const linuxSpecial = "/routed-current"
	var pf etcd.OPNsenseAssignment
	waitServeTestWithin(t, ctx, nil, 12*time.Second, "automatic prerequisite OPNsense permit", func() bool {
		rows, err := store.Get(ctx, pfKey+pfSpecial)
		return err == nil && len(rows.Kvs) == 1 && json.Unmarshal(rows.Kvs[0].Value, &pf) == nil
	})
	pfExpected.OperationID, pfExpected.ExpiresAt = pf.Permit.OperationID, pf.Permit.ExpiresAt
	if !strings.HasPrefix(pf.Permit.OperationID, "opnsense-auto-") || !reflect.DeepEqual(pfExpected, pf.Permit) ||
		compiler.VerifyOPNsenseNodeArtifact(pf.Artifact, pf.Permit.TenantID, pf.Permit.NodeID, pf.Permit.NamespaceID, pf.Permit.PlanHash) != nil {
		t.Fatal("official mixed coordinator did not assign the exact prerequisite artifact")
	}
	operator := filepath.Join(dir, "mixed-schedule-operator.json")
	data := filepath.Join(dir, "mixed-schedule-operation.json")
	writeServeTestJSON(t, operator, blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery})
	record := func(command, flag string, target any) {
		t.Helper()
		writeServeTestJSON(t, data, target)
		if out, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", operator, flag, data).CombinedOutput(); err != nil {
			t.Fatalf("%s on active mixed scheduler failed: %v (%s)", command, err, out)
		}
	}
	rules, management := serveTestDigest([]byte("fixture-pf-rules")), serveTestDigest([]byte("fixture-pf-management"))
	receipt, err := domain.SignOPNsenseInstallation(domain.OPNsenseInstallation{SchemaVersion: domain.OPNsenseReceiptVersion,
		AuthorityID: config.Recovery.AuthorityID, Permit: pf.Permit, RulesDigest: rules, ManagementDigest: management}, signers.pf)
	if err != nil {
		t.Fatal(err)
	}
	record("record-opnsense-receipt", "--receipt", receipt)
	missing, err := store.Get(ctx, linuxKey+linuxSpecial)
	if err != nil || len(missing.Kvs) != 0 {
		t.Fatal("a mixed upper operation was issued before OPNsense readiness")
	}
	watching, stop := context.WithTimeout(ctx, 4*time.Second)
	for update := range store.Watch(watching, linuxKey+linuxSpecial, clientv3.WithRev(missing.Header.Revision+1)) {
		if update.Err() != nil || len(update.Events) != 0 {
			stop()
			t.Fatalf("mixed coordinator advanced during the native-readiness outage: %v", update.Err())
		}
	}
	if watching.Err() != context.DeadlineExceeded {
		stop()
		t.Fatal("the watch closed before a full coordinator cycle without a native observation")
	}
	stop()
	value, err := domain.SignOPNsenseReadiness(domain.OPNsenseReadiness{SchemaVersion: domain.OPNsenseReadinessVersion,
		AuthorityID: config.Recovery.AuthorityID, Permit: pf.Permit, RulesDigest: rules, ManagementDigest: management,
		ReceiptDigest: serveTestDigest([]byte(testJSON(t, receipt))), ObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}, signers.pf)
	if err != nil {
		t.Fatal(err)
	}
	record("record-opnsense-readiness", "--observation", value)
	var upper etcd.RoutedAssignment
	waitServeTestWithin(t, ctx, nil, 10*time.Second, "automatic Linux operation after fresh PF readiness", func() bool {
		rows, err := store.Get(ctx, linuxKey+linuxSpecial)
		return err == nil && len(rows.Kvs) == 1 && json.Unmarshal(rows.Kvs[0].Value, &upper) == nil
	})
	linuxExpected.OperationID, linuxExpected.ExpiresAt = upper.Permit.OperationID, upper.Permit.ExpiresAt
	if !strings.HasPrefix(upper.Permit.OperationID, "routed-auto-") || !reflect.DeepEqual(linuxExpected, upper.Permit) ||
		compiler.VerifyLinuxHostNodeArtifact(upper.Artifact, upper.Permit.TenantID, upper.Permit.NodeID, upper.Permit.NamespaceID, upper.Permit.PlanHash) != nil {
		t.Fatal("official mixed coordinator did not authorize the exact Linux scope")
	}
	for _, key := range []string{pfKey + "/opnsense-operations/", linuxKey + "/routed-operations/"} {
		rows, err := store.Get(ctx, key, clientv3.WithPrefix())
		if err != nil || len(rows.Kvs) != 1 || rows.Kvs[0].CreateRevision != rows.Kvs[0].ModRevision {
			t.Fatalf("two official coordinators did not share one immutable operation: %v", err)
		}
	}
	t.Log("both official mixed coordinators issued the OPNsense prerequisite first, held the Linux scope across an actual no-readiness watch, and shared one Linux permit after receiving fresh PF evidence")
}
