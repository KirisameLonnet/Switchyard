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
)

func serveTestReserveRecoveredAuthority(t *testing.T, ctx context.Context, dir string, config serveConfig, authority, original *clientv3.Client, old *os.Process, oldSnapshot string) {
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
	changed, err := database.Exec(ctx, "UPDATE public.sessions SET active = false WHERE active")
	if err != nil || changed.RowsAffected() == 0 {
		t.Fatal("failed to exercise native session tampering in the paired restore")
	}
	refuse(current, etcd.ErrIdentityCheckpointMismatch.Error())
	t.Log("the original cluster was stopped; real restored intent, PostgreSQL pair and native node proof produced one successor reservation while both write gates stayed closed")
}
