//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/adapters/postgres"
	"switchyard/internal/domain"
)

type mixedRecoverySeal struct {
	pair              identityCheckpointConfig
	snapshot          string
	retiredIntentArgs []string
}

func mixedNativeTakeover() bool {
	return os.Getenv("SWITCHYARD_MIXED_NATIVE_FAULT") == "recovery-takeover"
}

func sealMixedRecoveryStores(t *testing.T, ctx context.Context, dir string, config serveConfig, original *clientv3.Client) *mixedRecoverySeal {
	t.Helper()
	cluster := func(dsn string) string {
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
	pair := identityCheckpointConfig{Recovery: config.Recovery, IntentRoot: config.ETCD.Root, PrincipalBinding: config.Ory.PrincipalBinding,
		ProductDSN: isolatedBootstrapDSN, KratosDSN: isolatedBootstrapDSN, KratosSchema: "public", ProductClusterID: cluster(isolatedBootstrapDSN)}
	pair.KratosClusterID = pair.ProductClusterID
	identityFile := filepath.Join(dir, "route-identity-checkpoint.json")
	writeServeTestJSON(t, identityFile, pair)
	if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "checkpoint-identity", "--config", identityFile).CombinedOutput(); err != nil {
		t.Fatalf("route paired checkpoint: %v %s", err, out)
	}
	snapshot := filepath.Join(dir, "route-sealed-intent.db")
	saveServeTestIntentSnapshot(t, ctx, config.ETCD, original, snapshot)
	writeServeTestFile(t, "/tmp/route-identity-sealed", []byte("ready\n"))
	waitServeTest(t, ctx, nil, func() bool { _, err := os.Stat("/tmp/route-identity-restored"); return err == nil })
	const identityDSN = "postgres://localtest@127.0.0.1:15432/identity_exact?sslmode=disable"
	pair.ProductDSN, pair.KratosDSN = identityDSN, identityDSN
	pair.ProductClusterID, pair.KratosClusterID = cluster(identityDSN), cluster(identityDSN)
	return &mixedRecoverySeal{pair: pair, snapshot: snapshot}
}

func verifyMixedTakeoverAuthority(t *testing.T, ctx context.Context, dir string, config serveConfig, original *clientv3.Client,
	signers mixedReleaseSigners, recoveryID string, nodes mixedStageNodeClients, first, second *http.Client,
	replicas routedSchedulingReplicas, inputs domain.CompilationInputs, candidate []byte, presealed ...*mixedRecoverySeal,
) {
	t.Helper()
	var sealed *mixedRecoverySeal
	if len(presealed) != 0 {
		sealed = presealed[0]
	}
	if sealed == nil {
		sealed = sealMixedRecoveryStores(t, ctx, dir, config, original)
	}
	pair, snapshot := sealed.pair, sealed.snapshot
	target, restored, peerKey, _ := startServeTestEtcdAs(t, ctx, dir, "reserve-matching", snapshot, "intent-client")
	target.Root = config.ETCD.Root
	res, err := restored.Get(ctx, target.Root+"/authority/writer-head")
	if err != nil || len(res.Kvs) != 1 {
		t.Fatal("restored mixed mirror unavailable")
	}
	providerCA, providerCert, providerKey, kratosKey, _, _ := serveTestTLS(t, dir, "route-restored-kratos")
	recovery := recoveryReservationConfig{identityCheckpointConfig: pair, RestoredIntent: target, RestoredIntentClusterID: res.Header.ClusterId,
		RestoredServerKeys: []string{peerKey}, RestoredKratosKeys: []string{kratosKey}, RecoveryID: recoveryID, NextEpoch: "route-successor"}
	serveTestUseRecoveredRuntime(t, ctx, dir, &recovery, restored)
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	keys := []string{target.Root + "/authority/writer-head"}
	for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
		prefix := mixedStagePrefix(target.Root, scope)
		rows, err := restored.Get(ctx, prefix+"activated")
		var activated domain.SignedRouteStageReceipt
		if err != nil || len(rows.Kvs) != 1 || json.Unmarshal(rows.Kvs[0].Value, &activated) != nil {
			t.Fatal("missing original scoped activation")
		}
		p := activated.Receipt.Permit
		keys = append(keys, prefix+"assignment", prefix+"assignment-history/"+encode(p.Assignment.Epoch)+"/"+strconv.FormatUint(p.Assignment.Fence, 10),
			prefix+"activated", prefix+"operations/"+encode(p.OperationID), prefix+"receipts/"+encode(p.OperationID), prefix+"current/"+encode(p.Target.StepID))
	}
	if mixedNativeTakeover() {
		const role = "recovered-route-node"
		if _, err := restored.RoleAdd(ctx, role); err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			if _, err := restored.RoleGrantPermission(ctx, role, key, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := restored.UserRevokeRole(ctx, "intent-node", "fixture-node"); err != nil {
			t.Fatal(err)
		}
		if _, err := restored.UserGrantRole(ctx, "intent-node", role); err != nil {
			t.Fatal(err)
		}
	} else {
		serveTestNodeACL(t, ctx, restored, "intent", keys...)
	}
	node := target
	node.CertFile, node.KeyFile = filepath.Join(dir, "reserve-matching-node.pem"), filepath.Join(dir, "reserve-matching-node-key.pem")
	nodeTLS, err := etcdClientTLS(node)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := connectETCD(node.Endpoints, nodeTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := reader.Get(ctx, target.Root+"/", clientv3.WithPrefix()); err == nil {
		t.Fatal("restored node received full intent scan permission")
	}
	file := filepath.Join(dir, "route-successor.json")
	writeServeTestJSON(t, file, recovery)
	run := func(command string, receipt string) ([]byte, error) {
		args := []string{command, "--config", file}
		if receipt != "" {
			args = append(args, "--receipt", receipt)
		}
		return exec.CommandContext(ctx, "/tmp/switchyard", args...).CombinedOutput()
	}
	commands := []string{"reserve-recovered-authority", "prepare-recovered-grants", "stage-recovered-grant-ledger", "stage-recovered-grant-fences"}
	for _, command := range commands {
		out, err := run(command, "")
		if err != nil {
			t.Fatalf("mixed %s: %v %s", command, err, out)
		}
		if command == "reserve-recovered-authority" {
			var reserved etcd.RecoveryReservation
			if json.Unmarshal(out, &reserved) != nil || reserved.NodeEvidence.Version != "switchyard.node-recovery-result.v2" || reserved.NodeEvidence.ConfirmedScopes != 2 || len(reserved.NextHead.RoutedSigners) != 2 {
				t.Fatal("reservation lost the issued route cohort")
			}
		}
		if replay, err := run(command, ""); err != nil || !bytes.Equal(replay, out) {
			t.Fatalf("mixed %s replay changed: %v %s", command, err, replay)
		}
	}
	raw, err := run("prepare-node-takeover", "")
	var round etcd.NodeTakeoverRound
	if err != nil || json.Unmarshal(raw, &round) != nil || round.Version != "switchyard.node-takeover-round.v2" || len(round.Routes) != 2 || len(round.Challenges) != 0 {
		t.Fatalf("mixed takeover round: %v %s", err, raw)
	}
	if replay, err := run("prepare-node-takeover", ""); err != nil || !bytes.Equal(replay, raw) {
		t.Fatal("takeover retry changed exact challenges")
	}
	refuse := func(command, receipt string, expected error) {
		t.Helper()
		out, err := run(command, receipt)
		if err == nil || !bytes.Contains(out, []byte(expected.Error())) {
			t.Fatalf("%s did not refuse %v: %v %s", command, expected, err, out)
		}
		t.Logf("mixed takeover refused: command=%s exit=%v result=%s", command, err, strings.TrimSpace(string(out)))
	}
	refuse("confirm-node-takeover", "", etcd.ErrNodeRecoveryMissing)
	maintenance, closeAuthority, err := openRecoveryMaintenance(ctx, config.Recovery)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAuthority()
	if mixedNativeTakeover() {
		stageMixedNativeTakeover(t, ctx, dir, config, recovery, node, authorityClientForMixed(t, ctx, config.Recovery.ETCD), round)
	}
	for index, challenge := range round.Routes {
		scope := challenge.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope
		key := signers.linux
		if scope == mixedPFScope {
			key = signers.pf
		}
		identity := domain.NodeRecoverySigner{Scope: scope, PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		if challenge.Validate(identity) != nil || challenge.IntentClusterID != recovery.RestoredIntentClusterID || challenge.NextEpoch != recovery.NextEpoch {
			t.Fatal("takeover changed its reserved target")
		}
		actual, err := maintenance.ReadRouteTakeoverChallenge(ctx, target.Root, recovery.NextEpoch, scope)
		if err != nil || !actual.Equal(challenge) {
			t.Fatalf("scoped independent takeover challenge: %v", err)
		}
		projected, err := maintenance.ReadRouteTakeoverProjection(ctx, reader, challenge)
		if err != nil || serveTestDigest(projected) != challenge.Source.Measurement.Challenge.Activation.Receipt.Permit.Assignment.ProjectedArtifactDigest {
			t.Fatalf("scoped restored projection: %v", err)
		}
		probe, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
		_, sourceErr := maintenance.ReadRouteTakeoverProjection(probe, original, challenge)
		cancel()
		if sourceErr == nil {
			t.Fatal("source cluster substituted for the reserved restored cluster")
		}
		if _, err := etcd.RouteTakeoverPeerVerifier(challenge, []string{strings.Repeat("f", 64)}); err == nil {
			t.Fatal("wrong restored TLS identity was accepted")
		}
		var proof domain.SignedRouteTakeover
		if mixedNativeTakeover() {
			side := "linux"
			if scope == mixedPFScope {
				side = "pf"
			}
			waitServeTestWithin(t, ctx, nil, 50*time.Second, "actual native "+side+" takeover", func() bool {
				return readAuthorizeInput("/tmp/mixed-native-takeover-"+side+".json", &proof, 256<<10) == nil
			})
			if proof.Verify(challenge, identity) != nil {
				t.Fatal("actual native takeover did not bind the reserved challenge")
			}
			t.Logf("actual %s durable route takeover public key: %s", side, identity.PublicKey)
			t.Logf("actual %s durable route takeover proof: %s", side, testJSON(t, proof))
		} else {
			measurement := domain.RouteTakeoverMeasurement{Version: domain.RouteTakeoverMeasurementVersion, Challenge: challenge, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
				ObservationDigest: challenge.Source.Measurement.ObservationDigest, JournalDigest: challenge.Source.Measurement.JournalDigest}
			var err error
			proof, err = domain.SignRouteTakeover(measurement, key)
			if err != nil {
				t.Fatal(err)
			}
		}
		receipt := filepath.Join(dir, "route-takeover-"+strconv.Itoa(index)+".json")
		forged := proof
		forged.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		writeServeTestJSON(t, receipt, forged)
		refuse("record-route-takeover", receipt, domain.ErrNodeRecoveryProof)
		writeServeTestJSON(t, receipt, proof)
		for range 2 {
			if out, err := run("record-route-takeover", receipt); err != nil {
				t.Fatalf("mixed takeover record: %v %s", err, out)
			}
		}
		if index == 0 {
			refuse("confirm-node-takeover", "", etcd.ErrNodeRecoveryMissing)
		}
	}
	confirmed, err := run("confirm-node-takeover", "")
	var result etcd.NodeTakeoverResult
	if err != nil || json.Unmarshal(confirmed, &result) != nil || result.Version != "switchyard.node-takeover-result.v2" || result.ConfirmedScopes != 2 {
		t.Fatalf("mixed takeover aggregate: %v %s", err, confirmed)
	}
	if replay, err := run("confirm-node-takeover", ""); err != nil || !bytes.Equal(replay, confirmed) {
		t.Fatal("mixed takeover confirmation changed on replay")
	}
	mirror, err := restored.Get(ctx, target.Root+"/authority/writer-head")
	if err != nil || len(mirror.Kvs) != 1 || !strings.HasPrefix(string(mirror.Kvs[0].Value), "maintenance:") {
		t.Fatal("takeover confirmation opened the restored writer")
	}
	verifyMixedRecoveredPublication(t, ctx, dir, config, recovery, restored, testProviderTLS{providerCA, providerCert, providerKey}, signers, nodes, first, second, replicas, inputs, candidate, sealed)
	if mixedNativeTakeover() {
		t.Log("actual native mixed source, restored target and durable takeover signatures all matched the independently reserved successor")
		return
	}
	t.Log("formal mixed route source cohorts, actual paired PostgreSQL/etcd restore, successor reservation, real grant staging, scoped restored mTLS projection and takeover challenge/receipt/aggregate replay passed; native source/takeover signatures are fixtures in this control-plane test; actual successor activation and publication are covered, native fencing or packet routing is not claimed")
}
