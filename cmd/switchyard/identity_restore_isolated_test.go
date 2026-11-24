//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"switchyard/internal/adapters/etcd"
)

func serveTestIdentityRestore(t *testing.T, ctx context.Context, dir string, config serveConfig, pem, password []byte, identity string, prior *http.Client) {
	t.Helper()
	const checkpointCommand = "checkpoint-identity"
	const auditCommand = "audit-identity-restore"
	cluster := func(dsn string) string {
		t.Helper()
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatal("unavailable isolated PostgreSQL")
		}
		defer pool.Close()
		var result string
		if err := pool.QueryRow(ctx, "SELECT system_identifier::text FROM pg_control_system()").Scan(&result); err != nil || result == "" {
			t.Fatal("could not identify isolated PostgreSQL")
		}
		return result
	}
	restoredDSN := func(database string) string {
		return "postgres://localtest@127.0.0.1:15432/" + database + "?sslmode=disable"
	}
	originalCluster := cluster(isolatedBootstrapDSN)
	restoredCluster := cluster(restoredDSN("localtest"))
	if originalCluster == restoredCluster {
		t.Fatal("restore fixture must have a distinct physical Postgres cluster")
	}
	checkpointConfig := identityCheckpointConfig{Recovery: config.Recovery, IntentRoot: config.ETCD.Root, PrincipalBinding: config.Ory.PrincipalBinding,
		ProductDSN: isolatedBootstrapDSN, KratosDSN: isolatedBootstrapDSN, KratosSchema: "public",
		ProductClusterID: originalCluster, KratosClusterID: originalCluster}
	run := func(command string, opts identityCheckpointConfig) ([]byte, error) {
		t.Helper()
		path := filepath.Join(dir, command+".json")
		writeServeTestJSON(t, path, opts)
		return exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", path).CombinedOutput()
	}
	if data, err := run(checkpointCommand, checkpointConfig); err == nil || !bytes.Contains(data, []byte(etcd.ErrIdentityCheckpoint.Error())) {
		t.Fatalf("identity checkpoint accepted an active epoch: %v", err)
	}
	marker := func(name string) { writeServeTestFile(t, "/tmp/"+name, []byte("ready\n")) }
	waitMarker := func(name string) {
		t.Helper()
		waitServeTest(t, ctx, nil, func() bool { _, err := os.Stat("/tmp/" + name); return err == nil })
	}
	marker("identity-capture-early")
	waitMarker("identity-early-restored")
	wrongRuntime := config
	wrongRuntime.Postgres.DSN = restoredDSN("identity_old")
	wrongRuntime.HTTPListen = "127.0.0.1:0"
	wrongRuntimeFile := filepath.Join(dir, "wrong-identity-serve.json")
	writeServeTestJSON(t, wrongRuntimeFile, wrongRuntime)
	coldStart, cancelStart := context.WithTimeout(ctx, 4*time.Second)
	result, err := exec.CommandContext(coldStart, "/tmp/switchyard", "serve", "--config", wrongRuntimeFile).CombinedOutput()
	timedOut := coldStart.Err() != nil
	cancelStart()
	if err == nil || timedOut || !bytes.Contains(result, []byte("product identity database does not match the issued authority")) {
		t.Fatalf("active writer configuration did not reject the old identity database: %v", err)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	second := serveTestClient(t, "127.0.0.1:8444", pem, jar)
	action, csrf := serveTestLoginFlow(t, ctx, second)
	credentials := []byte(testJSON(t, map[string]string{"method": "password", "identifier": "local-admin",
		"password": string(password), "csrf_token": csrf}))
	if code, _ := serveTestRequest(t, ctx, second, http.MethodPost, action, credentials, true); code != http.StatusOK {
		t.Fatalf("new Kratos session after the old backup failed: %d", code)
	}
	clear(credentials)
	operator := filepath.Join(dir, "identity-disable-restore.json")
	writeServeTestJSON(t, operator, accountOperatorConfig{Intent: config.ETCD, Recovery: config.Recovery,
		PostgresDSN: isolatedBootstrapDSN, BootstrapSocket: isolatedBootstrapSocket, PrincipalBinding: config.Ory.PrincipalBinding})
	if data, err := exec.CommandContext(ctx, "/tmp/switchyard", "disable-account", "--config", operator, "--identity", identity).CombinedOutput(); err != nil {
		t.Fatalf("could not advance the product identity state: %v (%s)", err, data)
	}
	seal := filepath.Join(dir, "identity-restore-maintenance.json")
	writeServeTestJSON(t, seal, maintenanceConfig{Intent: config.ETCD, Recovery: config.Recovery,
		Identity: &identityMaintenanceConfig{PostgresDSN: isolatedBootstrapDSN, PrincipalBinding: config.Ory.PrincipalBinding}})
	for _, command := range []string{"maintenance", "checkpoint-authority"} {
		if data, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", seal).CombinedOutput(); err != nil {
			t.Fatalf("could not seal intent before identity audit: %v (%s)", err, data)
		}
	}
	incorrectSource := checkpointConfig
	incorrectSource.ProductDSN, incorrectSource.KratosDSN = restoredDSN("identity_old"), restoredDSN("identity_old")
	incorrectSource.ProductClusterID, incorrectSource.KratosClusterID = restoredCluster, restoredCluster
	if data, err := run(checkpointCommand, incorrectSource); err == nil ||
		!bytes.Contains(data, []byte(etcd.ErrIdentityCheckpointMismatch.Error())) {
		t.Fatalf("first checkpoint accepted an old pair as its authoritative source: %v (%s)", err, data)
	}
	record, err := run(checkpointCommand, checkpointConfig)
	var captured etcd.IdentityCheckpoint
	if err != nil || json.Unmarshal(record, &captured) != nil || captured.IntentRoot != config.ETCD.Root ||
		captured.Identity.Product.ClusterID != originalCluster || captured.Identity.Kratos.ClusterID != originalCluster ||
		captured.Identity.Product.Tables < 8 || captured.Identity.Kratos.Tables < 4 || len(captured.IntentDigest) != 64 {
		t.Fatalf("identity pair was not actually checkpointed: %v (%s)", err, record)
	}
	if second, err := run(checkpointCommand, checkpointConfig); err != nil || !bytes.Equal(second, record) {
		t.Fatalf("checkpoint did not replay exact captured identity data: %v", err)
	}
	expectMismatch := func(opts identityCheckpointConfig, label string) {
		t.Helper()
		data, err := run(auditCommand, opts)
		if err == nil || !bytes.Contains(data, []byte(etcd.ErrIdentityCheckpointMismatch.Error())) {
			t.Fatalf("%s did not report a provenance mismatch: %v (%s)", label, err, data)
		}
	}
	expectMismatch(checkpointConfig, "original physical cluster")
	marker("identity-sealed")
	waitMarker("identity-exact-restored")

	option := func(product, kratos string) identityCheckpointConfig {
		next := checkpointConfig
		next.ProductDSN, next.KratosDSN = restoredDSN(product), restoredDSN(kratos)
		next.ProductClusterID, next.KratosClusterID = restoredCluster, restoredCluster
		return next
	}
	older := "identity_old"
	exact := "identity_exact"
	expectMismatch(option(older, older), "old backup pair")
	expectMismatch(option(older, exact), "old product with exact Kratos")
	expectMismatch(option(exact, older), "exact product with old Kratos")
	if restored, err := run(auditCommand, option(exact, exact)); err != nil || !bytes.Equal(restored, record) {
		t.Fatalf("exact pg_restore contents failed the independent audit: %v (%s)", err, restored)
	}
	t.Log("real pg_dump and pg_restore into another PostgreSQL cluster distinguished exact, older and mixed identity data")

	target, err := pgxpool.New(ctx, restoredDSN(exact))
	if err != nil {
		t.Fatal("could not connect to disposable restored identity database")
	}
	defer target.Close()
	updated, err := target.Exec(ctx, "UPDATE public.sessions SET active = false WHERE active")
	if err != nil || updated.RowsAffected() == 0 {
		t.Fatalf("could not change a restored Kratos session: %v", err)
	}
	expectMismatch(option(exact, exact), "changed native Kratos session")
	if status, _ := serveTestRequest(t, ctx, prior, http.MethodGet, "/self-service/login/browser", nil, true); status != http.StatusServiceUnavailable {
		t.Fatal("identity audit reopened the old controller")
	}
	t.Log("a changed restored native Kratos session failed audit and controllers stayed in maintenance")
}
