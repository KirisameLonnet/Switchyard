//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/grantadmin"
)

func serveTestReserveRecoveredAuthority(t *testing.T, ctx context.Context, dir string, config serveConfig, authority, original *clientv3.Client, old *os.Process, oldSnapshot string, mismatch bool) {
	t.Helper()
	const exactIdentity = "postgres://localtest@127.0.0.1:15432/identity_exact?sslmode=disable"
	sourceID := func(dsn string) string {
		t.Helper()
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		database, err := postgres.ReadProductIdentityDatabase(ctx, pool)
		if err != nil {
			t.Fatal(err)
		}
		return database.ClusterID
	}
	pair := identityCheckpointConfig{Recovery: config.Recovery, IntentRoot: config.ETCD.Root,
		PrincipalBinding: config.Ory.PrincipalBinding, ProductDSN: isolatedBootstrapDSN, KratosDSN: isolatedBootstrapDSN,
		KratosSchema: "public", ProductClusterID: sourceID(isolatedBootstrapDSN)}
	pair.KratosClusterID = pair.ProductClusterID
	checkpointPath := filepath.Join(dir, "reserve-source-identity.json")
	writeServeTestJSON(t, checkpointPath, pair)
	if reply, err := exec.CommandContext(ctx, "/tmp/switchyard", "checkpoint-identity", "--config", checkpointPath).CombinedOutput(); err != nil {
		t.Fatalf("could not anchor the actual paired source: %v (%s)", err, reply)
	}
	snapshot := filepath.Join(dir, "reserve-exact-intent.db")
	saveServeTestSnapshot(t, ctx, original, snapshot)
	if err := old.Kill(); err != nil {
		t.Fatal(err)
	}
	probe, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	_, err := original.Get(probe, config.ETCD.Root+"/authority/writer-head")
	cancel()
	if err == nil {
		t.Fatal("old intent cluster unexpectedly remained reachable")
	}
	writeServeTestFile(t, "/tmp/reserve-identity-sealed", []byte("ready\n"))
	waitServeTest(t, ctx, nil, func() bool { _, err := os.Stat("/tmp/reserve-identity-restored"); return err == nil })
	pair.ProductDSN, pair.KratosDSN = exactIdentity, exactIdentity
	pair.ProductClusterID = sourceID(exactIdentity)
	pair.KratosClusterID = pair.ProductClusterID
	target := func(label, file string) (recoveryReservationConfig, *clientv3.Client) {
		t.Helper()
		// The snapshot retains etcd RBAC. A new CA issues a fresh key for
		// the restored operator username without re-enabling the old certificate.
		cfg, client, spki, _ := startServeTestEtcdAs(t, ctx, dir, label, file, "intent-client")
		cfg.Root = config.ETCD.Root
		res, err := client.Get(ctx, cfg.Root+"/authority/writer-head")
		if err != nil || res.Header == nil || len(res.Kvs) != 1 {
			t.Fatal("restored authority has no expected mirror")
		}
		return recoveryReservationConfig{identityCheckpointConfig: pair, RestoredIntent: cfg,
			RestoredIntentClusterID: res.Header.ClusterId, RestoredServerKeys: []string{spki}, RecoveryID: "native-recovery-2",
			NextEpoch: "successor-epoch"}, client
	}
	stale, _ := target("reserve-older", oldSnapshot)
	current, restored := target("reserve-matching", snapshot)
	obsolete := current.RestoredIntent
	obsolete.CertFile, obsolete.KeyFile = config.ETCD.CertFile, config.ETCD.KeyFile
	oldTransport, err := etcdClientTLS(obsolete)
	if err != nil {
		t.Fatal(err)
	}
	oldClient, err := connectETCD(obsolete.Endpoints, oldTransport)
	if err != nil {
		t.Fatal(err)
	}
	oldProbe, stopProbe := context.WithTimeout(ctx, time.Second)
	_, err = oldClient.Get(oldProbe, current.IntentRoot+"/authority/writer-head")
	stopProbe()
	oldClient.Close()
	if err == nil {
		t.Fatal("recovered intent accepted the retired client certificate")
	}
	run := func(file string) ([]byte, error) {
		return exec.CommandContext(ctx, "/tmp/switchyard", "reserve-recovered-authority", "--config", file).CombinedOutput()
	}
	cfgFile := filepath.Join(dir, "reserve-successor.json")
	prepareGrants := func() ([]byte, error) {
		return exec.CommandContext(ctx, "/tmp/switchyard", "prepare-recovered-grants", "--config", cfgFile).CombinedOutput()
	}
	refuse := func(input recoveryReservationConfig, expected string) {
		t.Helper()
		writeServeTestJSON(t, cfgFile, input)
		if reply, err := run(cfgFile); err == nil || !strings.Contains(string(reply), expected) {
			t.Fatalf("invalid successor evidence passed: %v (%s)", err, reply)
		}
	}
	refuse(stale, etcd.ErrCheckpointMismatch.Error())
	previousRound := current
	previousRound.RecoveryID = "native-recovery-1"
	refuse(previousRound, etcd.ErrNodeRecovery.Error())

	mirror := current.IntentRoot + "/authority/writer-head"
	sealed, err := restored.Get(ctx, mirror)
	if err != nil || len(sealed.Kvs) != 1 {
		t.Fatal("could not read the sealed restored writer mirror")
	}
	assertRuntimeClosed := func() {
		t.Helper()
		nextRuntime := config
		nextRuntime.ETCD, nextRuntime.Postgres.DSN = current.RestoredIntent, exactIdentity
		nextRuntime.Recovery.Epoch = current.NextEpoch
		nextRuntime.HTTPListen = "127.0.0.1:0"
		runtimeFile := filepath.Join(dir, "unissued-successor-serve.json")
		writeServeTestJSON(t, runtimeFile, nextRuntime)
		probe, stop := context.WithTimeout(ctx, 4*time.Second)
		defer stop()
		reply, err := exec.CommandContext(probe, "/tmp/switchyard", "serve", "--config", runtimeFile).CombinedOutput()
		if err == nil || probe.Err() != nil || !strings.Contains(string(reply), "recovery authority:") {
			t.Fatalf("successor started before authorization: %v", err)
		}
	}
	assertRuntimeClosed()
	writeServeTestJSON(t, cfgFile, current)
	if reply, err := prepareGrants(); err == nil || !strings.Contains(string(reply), etcd.ErrRecoveryReservation.Error()) {
		t.Fatalf("preparing tenants without a pending successor returned %v (%s)", err, reply)
	}
	type captured struct {
		body []byte
		err  error
	}
	parallel := make(chan captured, 1)
	go func() { raw, err := run(cfgFile); parallel <- captured{raw, err} }()
	raw, err := run(cfgFile)
	peer := <-parallel
	var reservation etcd.RecoveryReservation
	if err != nil || peer.err != nil || !bytes.Equal(raw, peer.body) || json.Unmarshal(raw, &reservation) != nil ||
		reservation.NextHead.Epoch != current.NextEpoch || reservation.NextHead.Generation != 2 ||
		reservation.NextHead.State != "maintenance" || reservation.NextHead.IntentClusterID != current.RestoredIntentClusterID ||
		reservation.NodeEvidence.ConfirmedScopes != 1 || reservation.IntentCheckpointDigest != reservation.NodeEvidence.CheckpointDigest {
		t.Fatalf("actual successor reservation failed to converge: %v (%s), %v (%s)", err, raw, peer.err, peer.body)
	}
	competing := current
	competing.NextEpoch = "different-successor-epoch"
	refuse(competing, etcd.ErrRecoveryReservation.Error())
	reservedKey := config.Recovery.HeadKey + "/reserved-epochs/"
	reserved, err := authority.Get(ctx, reservedKey, clientv3.WithPrefix())
	if err != nil || len(reserved.Kvs) != 1 || reserved.Kvs[0].Version != 1 ||
		string(reserved.Kvs[0].Key) != reservedKey+base64.RawURLEncoding.EncodeToString([]byte(current.NextEpoch)) {
		t.Fatal("reservation did not create exactly one immutable next epoch ID")
	}
	writeServeTestJSON(t, cfgFile, current)
	if mismatch {
		if reply, err := prepareGrants(); err == nil || !strings.Contains(string(reply), grantadmin.ErrRecoveryGrants.Error()) {
			t.Fatalf("anchored but inconsistent authorization was accepted: %v (%s)", err, reply)
		}
		response, err := authority.Get(ctx, testRecoveryGrantManifestKey(current))
		if err != nil || len(response.Kvs) != 0 {
			t.Fatal("inconsistent grants left an independent migration manifest")
		}
		assertRuntimeClosed()
		t.Log("real restored checkpoints and reservation passed but an independently sealed mismatched grant snapshot was refused without publishing a manifest")
		return
	}
	serveTestRecoveryGrants(t, ctx, authority, current, raw, prepareGrants)
	persisted, err := restored.Get(ctx, mirror)
	if err != nil || len(persisted.Kvs) != 1 || persisted.Header.Revision != sealed.Header.Revision ||
		!bytes.Equal(sealed.Kvs[0].Value, persisted.Kvs[0].Value) {
		t.Fatal("reserving a successor changed restored intent state")
	}
	assertRuntimeClosed()
	database, err := pgxpool.New(ctx, exactIdentity)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var session string
	if err := database.QueryRow(ctx, "SELECT id::text FROM public.sessions WHERE active LIMIT 1").Scan(&session); err != nil {
		t.Fatal("failed to exercise native session tampering in the paired restore")
	}
	setSessionActive := func(active bool) {
		t.Helper()
		result, err := database.Exec(ctx, "UPDATE public.sessions SET active = $1 WHERE id = $2::uuid", active, session)
		if err != nil || result.RowsAffected() != 1 {
			t.Fatal("could not restore the original native session contents")
		}
	}
	setSessionActive(false)
	refuse(current, etcd.ErrIdentityCheckpointMismatch.Error())
	setSessionActive(true)
	t.Log("the original cluster was stopped; real restored intent, PostgreSQL pair and native node proof produced one successor reservation while both write gates stayed closed")
	serveTestStageGrantLedger(t, ctx, cfgFile, current, database)
	assertRuntimeClosed()
}

func testRecoveryGrantManifestKey(config recoveryReservationConfig) string {
	return config.Recovery.HeadKey + "/successors/" +
		base64.RawURLEncoding.EncodeToString([]byte(config.Recovery.Epoch)) + "/authorization"
}

func serveTestRecoveryGrants(t *testing.T, ctx context.Context, authority *clientv3.Client, config recoveryReservationConfig, reservation []byte, run func() ([]byte, error)) {
	t.Helper()
	raw, err := run()
	var plan etcd.RecoveryGrants
	if err != nil || json.Unmarshal(raw, &plan) != nil || plan.NextEpoch != config.NextEpoch || len(plan.Tenants) != 3 ||
		plan.ReservationDigest != serveTestDigest(bytes.TrimSpace(reservation)) {
		t.Fatalf("could not prepare real restored authorization: %v (%s)", err, raw)
	}
	for i, tenant := range []string{"tenant-a", "tenant-b", "tenant-control"} {
		entry := plan.Tenants[i]
		generation := uint64(1)
		lastOperation := ""
		if i == 0 {
			generation = 2
			lastOperation = "grant-2"
		}
		fence := entry.PreviousFence
		if fence.TenantID != tenant || fence.AuthorityEpoch != config.Recovery.Epoch || fence.Generation != generation ||
			fence.Snapshot.PGRevision != generation || fence.Operation.ID != lastOperation || entry.NextGeneration != generation+1 {
			t.Fatalf("did not bind restored postgres and etcd grant progression for %q", tenant)
		}
	}
	manifest, err := authority.Get(ctx, testRecoveryGrantManifestKey(config))
	if err != nil || len(manifest.Kvs) != 1 || manifest.Kvs[0].Version != 1 ||
		!bytes.Equal(manifest.Kvs[0].Value, bytes.TrimSpace(raw)) {
		t.Fatal("independent authorization manifest missed exact durable storage")
	}
	database, err := pgxpool.New(ctx, config.ProductDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	setPhase := func(phase string) {
		t.Helper()
		result, err := database.Exec(ctx, `UPDATE switchyard_identity.authorization_operations SET phase = $1
			WHERE tenant_id = 'tenant-a' AND operation_id = 'grant-2'`, phase)
		if err != nil || result.RowsAffected() != 1 {
			t.Fatal("could not alter actual restored authorization operation")
		}
	}
	setPhase("prepared")
	if reply, err := run(); err == nil || !strings.Contains(string(reply), grantadmin.ErrRecoveryGrants.Error()) {
		t.Fatalf("restored incomplete authorization was accepted: %v (%s)", err, reply)
	}
	setPhase("complete")
	if retry, err := run(); err != nil || !bytes.Equal(retry, raw) {
		t.Fatalf("authorization plan exact retry did not converge: %v (%s)", err, retry)
	}
	t.Log("the restored PostgreSQL ledger and actual etcd grant snapshots bound all three successor tenants; the native pending operation was denied")
}

func serveTestStageGrantLedger(t *testing.T, ctx context.Context, cfgFile string, config recoveryReservationConfig, database *pgxpool.Pool) {
	t.Helper()
	command := func() *exec.Cmd {
		return exec.CommandContext(ctx, "/tmp/switchyard", "stage-recovered-grant-ledger", "--config", cfgFile)
	}
	readState := func(query string, args ...any) string {
		t.Helper()
		var state string
		if err := database.QueryRow(ctx, query, args...).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	const operations = `SELECT jsonb_agg(to_jsonb(o) ORDER BY o.preparation_revision)::text
		FROM switchyard_identity.authorization_operations o`
	const tenants = `SELECT string_agg(tenant_id || ':' || generation::text || ':' || auth_revision::text, ',' ORDER BY tenant_id)
		FROM switchyard_identity.authorization_tenants WHERE authority_epoch = $1`
	history := readState(operations)
	old := readState(tenants, config.Recovery.Epoch)
	blocker, err := database.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(context.Background())
	if _, err := blocker.Exec(ctx, "LOCK TABLE switchyard_identity.authorization_tenants IN SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	interrupted := command()
	var diagnostic bytes.Buffer
	interrupted.Stderr = &diagnostic
	if err := interrupted.Start(); err != nil {
		t.Fatal(err)
	}
	defer interrupted.Process.Kill()
	done := make(chan error, 1)
	go func() { done <- interrupted.Wait() }()
	waitServeTest(t, ctx, nil, func() bool {
		select {
		case err := <-done:
			t.Fatalf("grant stage exited before reaching the blocked native update: %v (%s)", err, diagnostic.String())
		default:
		}
		var waiting bool
		return database.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND query LIKE 'UPDATE switchyard_identity.authorization_tenants AS t%')`).Scan(&waiting) == nil && waiting
	})
	if err := interrupted.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || diagnostic.Len() != 0 {
		t.Fatalf("interrupted migration unexpectedly returned a command result: %v (%s)", err, diagnostic.String())
	}
	if err := blocker.Rollback(ctx); err != nil || readState(tenants, config.Recovery.Epoch) != old || readState(operations) != history {
		t.Fatal("interrupted migration changed the original tenant set or operations")
	}
	// Simulate unavailable successful output by discarding it, then execute
	// the new process with the same private configuration.
	if err := command().Run(); err != nil {
		t.Fatal(err)
	}
	result, err := command().CombinedOutput()
	if err != nil || !strings.Contains(string(result), `"state":"staged"`) ||
		readState(tenants, config.NextEpoch) != "tenant-a:3:2,tenant-b:2:1,tenant-control:2:1" ||
		readState(operations) != history {
		t.Fatalf("the new operation did not durably advance just the grant generations: %v (%s)", err, result)
	}
	if _, err := database.Exec(ctx, `UPDATE switchyard_identity.authorization_tenants SET authority_epoch = $1, generation = 2
		WHERE tenant_id = 'tenant-a'`, config.Recovery.Epoch); err != nil {
		t.Fatal(err)
	}
	if reply, err := command().CombinedOutput(); err == nil || !strings.Contains(string(reply), grantadmin.ErrRecoveryGrants.Error()) {
		t.Fatalf("mixed authority generations were accepted: %v (%s)", err, reply)
	}
	if _, err := database.Exec(ctx, `UPDATE switchyard_identity.authorization_tenants SET authority_epoch = $1, generation = 3
		WHERE tenant_id = 'tenant-a'`, config.NextEpoch); err != nil {
		t.Fatal(err)
	}
	var admission string
	if err := database.QueryRow(ctx, `UPDATE switchyard_identity.local_session_admissions SET revoked = true
		WHERE session_id = (SELECT session_id FROM switchyard_identity.local_session_admissions WHERE NOT revoked LIMIT 1)
		RETURNING session_id::text`).Scan(&admission); err != nil {
		t.Fatal(err)
	}
	if reply, err := command().CombinedOutput(); err == nil || !strings.Contains(string(reply), postgres.ErrIdentitySnapshot.Error()) {
		t.Fatalf("changed non-grant identity contents were ignored after staging: %v (%s)", err, reply)
	}
	if _, err := database.Exec(ctx, "UPDATE switchyard_identity.local_session_admissions SET revoked = false WHERE session_id = $1::uuid", admission); err != nil {
		t.Fatal(err)
	}
	t.Log("the real PostgreSQL grant stage rolled back a killed writer, recovered a lost result and refused mixed generations while preserving operation history")
}
