//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	clientv3 "go.etcd.io/etcd/client/v3"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/auth/grantadmin"
	"switchyard/internal/domain"
)

func serveTestReserveRecoveredAuthority(t *testing.T, ctx context.Context, dir string, config serveConfig, authority, original *clientv3.Client,
	fixture nativeRecoveryFixture, oldSnapshot string, mismatch bool, browser *http.Client, storage *serveTestReleaseStorage, latest *v1.GetCommitWorkResponse) {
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
	saveServeTestIntentSnapshot(t, ctx, config.ETCD, original, snapshot)
	for _, old := range fixture.oldIntent {
		if err := old.Kill(); err != nil {
			t.Fatal(err)
		}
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
	nativeCA, nativeCert, nativeKey, nativeDigest, _, _ := serveTestTLS(t, dir, "reserve-kratos")
	nativeTLS := testProviderTLS{CA: nativeCA, Certificate: nativeCert, Key: nativeKey}
	var restoredMembers []*os.Process
	target := func(label, file string) (recoveryReservationConfig, *clientv3.Client) {
		t.Helper()
		// The snapshot retains etcd RBAC. A new CA issues a fresh key for
		// the restored operator username without re-enabling the old certificate.
		var cfg serveETCD
		var client *clientv3.Client
		var spki string
		if len(fixture.authority) == 3 && label == "reserve-matching" {
			cfg, client, spki, restoredMembers = startServeTestQuorumAs(t, ctx, dir, label, file, label, "intent-client")
		} else {
			cfg, client, spki, _ = startServeTestEtcdAs(t, ctx, dir, label, file, "intent-client")
		}
		cfg.Root = config.ETCD.Root
		res, err := client.Get(ctx, cfg.Root+"/authority/writer-head")
		if err != nil || res.Header == nil || len(res.Kvs) != 1 {
			t.Fatal("restored authority has no expected mirror")
		}
		return recoveryReservationConfig{identityCheckpointConfig: pair, RestoredIntent: cfg,
			RestoredIntentClusterID: res.Header.ClusterId, RestoredServerKeys: []string{spki},
			RestoredKratosKeys: []string{nativeDigest}, RecoveryID: "native-recovery-2",
			NextEpoch: "successor-epoch", ReleaseObjects: config.ReleaseObjects}, client
	}
	stale, _ := target("reserve-older", oldSnapshot)
	current, restored := target("reserve-matching", snapshot)
	mode := os.Getenv("SWITCHYARD_SERVE_TEST_MODE")
	activating := mode == "serve-recovery-activate" || mode == "serve-recovery-quorum" || mode == "serve-large-recovery-activate" || fixture.password != nil
	if activating {
		serveTestUseRecoveredRuntime(t, ctx, dir, &current, restored)
	}
	if storage != nil {
		auditFile := filepath.Join(dir, "audit-external-intent-restore.json")
		audit := authorityCheckpointConfig{maintenanceConfig: maintenanceConfig{Intent: *current.RestoredIntentOperator, Recovery: current.Recovery},
			RestoredClusterID: current.RestoredIntentClusterID, ReleaseObjects: storage.config}
		writeServeTestJSON(t, auditFile, audit)
		raw, err := exec.CommandContext(ctx, "/tmp/switchyard", "audit-restore", "--config", auditFile).Output()
		var checkpoint etcd.WriterCheckpoint
		if err != nil || json.Unmarshal(raw, &checkpoint) != nil || len(checkpoint.StateDigest) != 64 {
			t.Fatalf("actual restored external snapshot could not be audited: %v", err)
		}
		missing, missingClient := target("reserve-missing-release", snapshot)
		encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		key := current.IntentRoot + "/tenants/" + encode(latest.TenantId) + "/work/" + encode(latest.WorkId) + "-release"
		if deleted, err := missingClient.Delete(ctx, key); err != nil || deleted.Deleted != 1 {
			t.Fatal("could not remove one manifest from the independent disposable negative restore")
		}
		audit.Intent, audit.RestoredClusterID = missing.RestoredIntent, missing.RestoredIntentClusterID
		writeServeTestJSON(t, auditFile, audit)
		if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "audit-restore", "--config", auditFile).CombinedOutput(); err == nil ||
			!bytes.Contains(out, []byte(etcd.ErrCheckpointRelease.Error())) {
			t.Fatalf("restore audit accepted a Work without its linked manifest: %v (%s)", err, out)
		}
		t.Log("the official restored audit accepted exact S3 history and refused a separate restored Work with its manifest removed")
	}
	if fixture.password != nil {
		serveTestRejectEarlyPasswordBackup(t, ctx, dir, current, fixture.password)
	}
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
	if storage != nil {
		noReader := current
		noReader.ReleaseObjects = nil
		refuse(noReader, etcd.ErrCheckpointRelease.Error())
	}
	previousRound := current
	previousRound.RecoveryID = "native-recovery-1"
	refuse(previousRound, etcd.ErrNodeRecovery.Error())
	oldProvider := current
	oldProvider.RestoredKratosKeys = []string{serveTestProviderDigest(t)}
	refuse(oldProvider, etcd.ErrRecoveryReservation.Error())
	oldProvider.RestoredKratosKeys = nil
	refuse(oldProvider, etcd.ErrRecoveryReservation.Error())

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
	if mode == "serve-recovery-quorum" {
		quorum := isolatedQuorum{name: "independent recovery", client: authority, endpoints: config.Recovery.ETCD.Endpoints, processes: fixture.authority}
		serveTestReservationMinority(t, ctx, cfgFile, quorum, current, restored)
	}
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
		len(reservation.NextHead.KratosServerKeys) != 1 || reservation.NextHead.KratosServerKeys[0] != nativeDigest ||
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
	stageFences := func() ([]byte, error) {
		return exec.CommandContext(ctx, "/tmp/switchyard", "stage-recovered-grant-fences", "--config", cfgFile).CombinedOutput()
	}
	if reply, err := stageFences(); err == nil || !strings.Contains(string(reply), grantadmin.ErrRecoveryGrants.Error()) {
		t.Fatalf("intent grants advanced before the actual PostgreSQL stage: %v (%s)", err, reply)
	}
	serveTestStageGrantLedger(t, ctx, cfgFile, current, database)
	serveTestStageGrantFences(t, ctx, authority, restored, current, stageFences)
	if reply, err := exec.CommandContext(ctx, "/tmp/switchyard", "stage-recovered-grant-ledger", "--config", cfgFile).CombinedOutput(); err != nil {
		t.Fatalf("PostgreSQL audit failed to follow completed intent staging: %v (%s)", err, reply)
	}
	serveTestTakeover(t, ctx, dir, cfgFile, current)
	assertRuntimeClosed()
	if activating {
		topology := []isolatedQuorum{
			{name: "independent recovery", client: authority, endpoints: config.Recovery.ETCD.Endpoints, processes: fixture.authority},
			{name: "restored intent", client: restored, endpoints: current.RestoredIntent.Endpoints, processes: restoredMembers},
		}
		serveTestActivateRecovery(t, ctx, dir, current, config, authority, restored, browser, nativeTLS, fixture.oldController, topology, fixture.password, storage, latest)
		return
	}
	serveTestIdentitySessionEpochs(t, ctx, dir, current, database, browser, nativeTLS)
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

func serveTestStageGrantFences(t *testing.T, ctx context.Context, authority, restored *clientv3.Client,
	config recoveryReservationConfig, run func() ([]byte, error)) {
	t.Helper()
	read := func(client *clientv3.Client, key string) []byte {
		t.Helper()
		result, err := client.Get(ctx, key)
		if err != nil || len(result.Kvs) != 1 {
			t.Fatalf("expected a stored %q record: %v", key, err)
		}
		return result.Kvs[0].Value
	}
	manifestKey := testRecoveryGrantManifestKey(config)
	receiptKey := strings.TrimSuffix(manifestKey, "/authorization") + "/authorization-staged"
	manifest := read(authority, manifestKey)
	var plan etcd.RecoveryGrants
	if err := json.Unmarshal(manifest, &plan); err != nil || len(plan.Tenants) != 3 {
		t.Fatal("expected exact grant manifest")
	}
	prefix := func(tenant string) string {
		return config.IntentRoot + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte(tenant)) + "/auth/"
	}
	first := plan.Tenants[0]
	key := prefix(first.PreviousFence.TenantID)
	complete := first.PreviousFence
	complete.AuthorityEpoch, complete.Generation, complete.Operation = config.NextEpoch, first.NextGeneration, domain.AuthFenceOperation{}
	// A mismatched pair can never be repaired by silently overwriting it.
	if _, err := restored.Put(ctx, key+"epoch", config.NextEpoch); err != nil {
		t.Fatal(err)
	}
	if reply, err := run(); err == nil || !strings.Contains(string(reply), grantadmin.ErrRecoveryGrants.Error()) {
		t.Fatalf("torn etcd grant fence was accepted: %v (%s)", err, reply)
	}
	unissued, err := authority.Get(ctx, receiptKey)
	if err != nil || len(unissued.Kvs) != 0 {
		t.Fatal("invalid stage issued a result")
	}
	// Persist a complete first tenant as could be left by an acknowledged
	// earlier batch, then resume the remaining writes using the real command.
	partial, err := restored.Txn(ctx).If(clientv3.Compare(clientv3.Value(key+"epoch"), "=", config.NextEpoch),
		clientv3.Compare(clientv3.Value(key+"fence"), "=", testJSON(t, first.PreviousFence))).
		Then(clientv3.OpPut(key+"epoch", config.NextEpoch), clientv3.OpPut(key+"fence", testJSON(t, complete))).Commit()
	if err != nil || !partial.Succeeded {
		t.Fatal("could not reproduce a valid partial batch in restored etcd")
	}
	snapshotKey := key + "snapshots/inventory-read"
	sourceSnapshots := read(restored, snapshotKey)
	raw, err := run()
	var result etcd.RecoveryGrantStageResult
	if err != nil || json.Unmarshal(raw, &result) != nil || result.NextEpoch != config.NextEpoch ||
		result.ManifestDigest != serveTestDigest(manifest) || result.ReservationDigest != plan.ReservationDigest ||
		len(result.IntentDigest) != 64 || result.Tenants != 3 || !bytes.Equal(bytes.TrimSpace(raw), read(authority, receiptKey)) {
		t.Fatalf("could not stage exact remaining fences: %v (%s)", err, raw)
	}
	if retry, err := run(); err != nil || !bytes.Equal(raw, retry) {
		t.Fatalf("retry did not converge on the independently stored result: %v (%s)", err, retry)
	}
	for _, item := range plan.Tenants {
		tenant := prefix(item.PreviousFence.TenantID)
		var staged domain.AuthFence
		if err := json.Unmarshal(read(restored, tenant+"fence"), &staged); err != nil ||
			string(read(restored, tenant+"epoch")) != config.NextEpoch || staged.AuthorityEpoch != config.NextEpoch ||
			staged.TenantID != item.PreviousFence.TenantID || staged.Generation != item.NextGeneration ||
			staged.Snapshot != item.PreviousFence.Snapshot || staged.Operation != (domain.AuthFenceOperation{}) {
			t.Fatal("result did not advance exactly the expected etcd grants")
		}
	}
	if !bytes.Equal(read(restored, snapshotKey), sourceSnapshots) {
		t.Fatal("grant stage rewrote the actual OPA data")
	}
	if _, err := restored.Put(ctx, snapshotKey, string(sourceSnapshots)+" "); err != nil {
		t.Fatal(err)
	}
	if reply, err := run(); err == nil || !strings.Contains(string(reply), etcd.ErrCheckpointMismatch.Error()) {
		t.Fatalf("modified non-fence bytes were accepted after staging: %v (%s)", err, reply)
	}
	if _, err := restored.Put(ctx, snapshotKey, string(sourceSnapshots)); err != nil {
		t.Fatal(err)
	}
	t.Log("the production command refused torn grant records, resumed persisted progress in real etcd, and independently recorded the exact sealed staged contents")
}
