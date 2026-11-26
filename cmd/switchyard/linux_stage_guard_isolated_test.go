//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/domain"
)

func verifyLinuxStageGuardHandoff(t *testing.T, ctx context.Context, intent *clientv3.Client, prefix string,
	activate, guard domain.RouteStagePermit,
) {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	waitLinuxStageMarker(t, ctx, "guard-initial", 12*time.Second)
	readyKey := prefix + "ready/" + encode([]byte(guard.Target.StepID))
	guardKey := prefix + "guard-observations/" + encode([]byte(guard.Target.StepID))
	ready, err := intent.Get(ctx, readyKey)
	var hold, activated domain.SignedRouteStageReceipt
	if err != nil || len(ready.Kvs) != 1 || json.Unmarshal(ready.Kvs[0].Value, &hold) != nil ||
		!hold.Receipt.Permit.Equal(guard) || readAuthorizeInput("/tmp/linux-stage-activation-receipt.json", &activated, 32<<10) != nil ||
		!activated.Receipt.Permit.Equal(activate) {
		t.Fatal("initial protection and activation were not recorded with their exact permits")
	}
	rejected, err := intent.Get(ctx, guardKey)
	if err != nil || len(rejected.Kvs) != 0 {
		t.Fatal("wrong scope or changed native classifier produced a guard observation")
	}
	observed, err := time.Parse(time.RFC3339Nano, hold.Receipt.ObservedAt)
	expiry, expiryErr := time.Parse(time.RFC3339Nano, activate.ExpiresAt)
	if err != nil || expiryErr != nil {
		t.Fatal("invalid observation or permit time")
	}
	// Observe real freshness expiry without changing the authority clock or a
	// signed record. The fixture has already checked both rejection paths.
	expires := observed.Add(30 * time.Second)
	if expiry.After(expires) {
		expires = expiry
	}
	timer := time.NewTimer(time.Until(expires) + 250*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	writeServeTestFile(t, "/tmp/linux-stage-guard-expired", []byte("ok\n"))
	waitLinuxStageMarker(t, ctx, "guard-live", 16*time.Second)
	samples, err := intent.Get(ctx, guardKey)
	var signed domain.SignedRouteStageGuardObservation
	pin, exists := activate.LocalProtectionPin()
	if err != nil || len(samples.Kvs) != 1 || !exists ||
		json.Unmarshal(samples.Kvs[0].Value, &signed) != nil || !signed.Observation.Matches(hold, activated, pin) ||
		samples.Kvs[0].ModRevision <= ready.Kvs[0].ModRevision {
		t.Fatal("the signed active guard did not retain the original protection and activation pins")
	}
	stillReady, err := intent.Get(ctx, readyKey)
	if err != nil || len(stillReady.Kvs) != 1 || stillReady.Kvs[0].ModRevision != ready.Kvs[0].ModRevision ||
		!bytes.Equal(stillReady.Kvs[0].Value, ready.Kvs[0].Value) {
		t.Fatal("active guard refresh changed the originally pinned protection record")
	}
	if response, err := intent.Delete(ctx, readyKey); err != nil || response.Deleted != 1 {
		t.Fatalf("failed to withdraw exact original protection in the fixture: %v", err)
	}
	writeServeTestFile(t, "/tmp/linux-stage-guard-withdrawn", []byte("ok\n"))
}
