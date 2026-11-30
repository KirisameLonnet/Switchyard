//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"net"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func recoverLinuxStageAfterExpiry(t *testing.T, ctx context.Context, dir string, replicas routedSchedulingReplicas,
	expired domain.RouteStagePermit, assertNoReceipt func(), run func(string, any, any),
) domain.RouteStagePermit {
	t.Helper()
	for _, replica := range replicas.processes {
		if err := replica.Kill(); err != nil {
			t.Fatal(err)
		}
	}
	for _, replica := range replicas.processes {
		select {
		case <-replica.done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	for _, address := range []string{pfReceiptFirst, pfReceiptSecond} {
		if connection, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
			_ = connection.Close()
			t.Fatalf("the isolated Work listener %s still accepted connections", address)
		}
	}
	writeServeTestFile(t, "/tmp/linux-stage-activation-resume", []byte("offline\n"))
	waitLinuxStageMarker(t, ctx, "activation-expiry-waiting", 8*time.Second)
	expiry, err := time.Parse(time.RFC3339Nano, expired.ExpiresAt)
	if err != nil || !time.Now().Before(expiry) {
		t.Fatal("the early offline recovery check must run before the old permit expires")
	}
	timer := time.NewTimer(time.Until(expiry) + 100*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	writeServeTestFile(t, "/tmp/linux-stage-expiry-elapsed", []byte("expired\n"))
	waitLinuxStageMarker(t, ctx, "activation-expiry-restored", 15*time.Second)
	assertNoReceipt()
	for i, config := range replicas.configs {
		startServeTestReplica(t, ctx, dir, config, replicas.addresses[i])
	}
	writeServeTestFile(t, "/tmp/linux-stage-expiry-authority-back", []byte("Work restored\n"))
	waitLinuxStageMarker(t, ctx, "activation-expiry-renewed-preparations", 15*time.Second)
	var renewed domain.RouteStagePermit
	run("issue-route-stage", routeStageIssueRequest{expired.Assignment, domain.ActivateIngress, "linux-stage-expired-retry", 45}, &renewed)
	if renewed.Target != expired.Target || renewed.Assignment != expired.Assignment || renewed.AttemptFence != expired.AttemptFence+1 {
		t.Fatal("controlled recovery did not get a higher attempt fence for the exact previous target")
	}
	writeServeTestJSON(t, "/tmp/linux-stage-new-activation-permit.json", renewed)
	t.Log("Linux local activation inverse completed while both actual Work processes were stopped; restart issued a higher attempt fence")
	return renewed
}
