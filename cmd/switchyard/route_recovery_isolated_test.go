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
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

func verifyMixedRouteRecoveryRound(t *testing.T, ctx context.Context, dir string, config serveConfig, intent *clientv3.Client,
	signers mixedReleaseSigners, nodes mixedStageNodeClients, activation domain.RouteStagePermit,
	browserFirst, browserSecond *http.Client, replicas routedSchedulingReplicas, inputs domain.CompilationInputs, candidate []byte,
) {
	t.Helper()
	operator := filepath.Join(dir, "route-recovery-operator.json")
	writeServeTestJSON(t, operator, authorityCheckpointConfig{maintenanceConfig: maintenanceConfig{Intent: config.ETCD, Recovery: config.Recovery}})
	for _, command := range []string{"maintenance", "checkpoint-authority"} {
		if raw, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", operator).CombinedOutput(); err != nil {
			t.Fatalf("formal route %s: %v %s", command, err, raw)
		}
	}
	if !activation.ValidAt(time.Now()) {
		t.Fatal("the maintenance refusal must exercise a still valid old permit")
	}
	if reply, err := nodes.authorized[mixedLinuxScope][0].ClaimRouteStage(ctx,
		&v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, activation))}); status.Code(err) != codes.FailedPrecondition || reply != nil {
		t.Fatalf("maintenance did not reject the old native claim: %v", err)
	} else {
		t.Logf("still valid old native permit refused after maintenance: %v", err)
	}
	sealed, err := intent.Get(ctx, config.ETCD.Root+"/authority/writer-head")
	if err != nil || len(sealed.Kvs) != 1 || !strings.HasPrefix(string(sealed.Kvs[0].Value), "maintenance:") {
		t.Fatal("source writer was not sealed")
	}
	file, proofFile := filepath.Join(dir, "route-recovery.json"), filepath.Join(dir, "route-recovery-proof.json")
	cfg := nodeRecoveryConfig{Intent: config.ETCD, Recovery: config.Recovery, RecoveryID: "route-round-1"}
	run := func(command string, proof *domain.SignedRouteRecovery) ([]byte, error) {
		t.Helper()
		writeServeTestJSON(t, file, cfg)
		args := []string{command, "--config", file}
		if proof != nil {
			writeServeTestJSON(t, proofFile, proof)
			args = append(args, "--proof", proofFile)
		}
		return exec.CommandContext(ctx, "/tmp/switchyard", args...).CombinedOutput()
	}
	refuse := func(command string, proof *domain.SignedRouteRecovery, expected error) {
		t.Helper()
		raw, err := run(command, proof)
		if err == nil || !bytes.Contains(raw, []byte(expected.Error())) {
			t.Fatalf("%s should refuse %v: %v %s", command, expected, err, raw)
		}
		t.Logf("route recovery refused: command=%s round=%s exit=%v result=%s", command, cfg.RecoveryID, err, strings.TrimSpace(string(raw)))
	}
	prepare := func() (etcd.RouteRecoveryRound, []byte) {
		t.Helper()
		raw, err := run("prepare-route-recovery", nil)
		var round etcd.RouteRecoveryRound
		if err != nil || json.Unmarshal(raw, &round) != nil || round.RecoveryID != cfg.RecoveryID || len(round.Challenges) != 2 {
			t.Fatalf("formal exact route recovery round: %v %s", err, raw)
		}
		return round, raw
	}
	round, raw := prepare()
	if _, replay := prepare(); !bytes.Equal(raw, replay) {
		t.Fatal("retry replaced the independently issued route recovery challenges")
	}
	refuse("confirm-route-recovery", nil, etcd.ErrNodeRecoveryMissing)
	refuse("confirm-node-recovery", nil, etcd.ErrNodeRecoveryMissing)
	sign := func(challenge domain.RouteRecoveryChallenge) domain.SignedRouteRecovery {
		t.Helper()
		key := signers.linux
		if challenge.Activation.Receipt.Permit.Target.Scope == mixedPFScope {
			key = signers.pf
		}
		identity := domain.NodeRecoverySigner{Scope: challenge.Activation.Receipt.Permit.Target.Scope,
			PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
		if challenge.Validate(identity) != nil || challenge.IntentRoot != config.ETCD.Root ||
			challenge.Activation.Receipt.Permit.Assignment.Release != activation.Assignment.Release {
			t.Fatal("recovery source changed the actual installed Work or signer")
		}
		proof, err := domain.SignRouteRecovery(domain.RouteRecoveryMeasurement{Version: domain.RouteRecoveryMeasurementVersion,
			Challenge: challenge, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
			ObservationDigest: challenge.Activation.Receipt.ObservationDigest, JournalDigest: challenge.Activation.Receipt.JournalDigest}, key)
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	proofs := make([]domain.SignedRouteRecovery, 0, 2)
	for index, challenge := range round.Challenges {
		proof := sign(challenge)
		proofs = append(proofs, proof)
		forged := proof
		forged.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		refuse("record-route-recovery", &forged, domain.ErrNodeRecoveryProof)
		foreign := proof
		foreign.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope.NamespaceID = "foreign"
		refuse("record-route-recovery", &foreign, domain.ErrNodeRecoveryProof)
		for range 2 {
			if raw, err := run("record-route-recovery", &proof); err != nil {
				t.Fatalf("formal signed route recovery record: %v %s", err, raw)
			}
		}
		if index == 0 {
			refuse("confirm-route-recovery", nil, etcd.ErrNodeRecoveryMissing)
			refuse("confirm-node-recovery", nil, etcd.ErrNodeRecoveryMissing)
		}
	}
	confirmed, err := run("confirm-route-recovery", nil)
	var result etcd.RouteRecoveryResult
	if err != nil || json.Unmarshal(confirmed, &result) != nil || result.ConfirmedScopes != 2 || result.CheckpointDigest != round.CheckpointDigest {
		t.Fatalf("formal two-platform recovery aggregate: %v %s", err, confirmed)
	}
	if replay, err := run("confirm-route-recovery", nil); err != nil || !bytes.Equal(confirmed, replay) {
		t.Fatal("route recovery aggregate was not an exact durable replay")
	}
	joined, err := run("confirm-node-recovery", nil)
	var sources etcd.NodeRecoveryResult
	if err != nil || json.Unmarshal(joined, &sources) != nil || sources.Version != "switchyard.node-recovery-result.v2" ||
		sources.ConfirmedScopes != 2 || sources.RecoveryID != cfg.RecoveryID || sources.CheckpointDigest != round.CheckpointDigest ||
		sources.AuthorityID != config.Recovery.AuthorityID || sources.Epoch != config.Recovery.Epoch || sources.EvidenceDigest == result.EvidenceDigest {
		t.Fatalf("issued route cohort did not produce its exact successor source aggregate: %v %s", err, joined)
	}
	if replay, err := run("confirm-node-recovery", nil); err != nil || !bytes.Equal(joined, replay) {
		t.Fatal("successor source aggregate replaced an exact route proof")
	}
	if os.Getenv("SWITCHYARD_SERVE_TEST_MODE") == mixedTakeoverMode {
		verifyMixedTakeoverAuthority(t, ctx, dir, config, intent, signers, cfg.RecoveryID, nodes, browserFirst, browserSecond, replicas, inputs, candidate)
		return
	}
	cfg.RecoveryID, cfg.PreviousID = "route-round-2", "wrong-round"
	refuse("prepare-route-recovery", nil, etcd.ErrNodeRecovery)
	cfg.PreviousID = "route-round-1"
	second, _ := prepare()
	cfg.PreviousID = ""
	refuse("record-route-recovery", &proofs[0], domain.ErrNodeRecoveryProof)
	for i, challenge := range second.Challenges {
		if challenge.Nonce == round.Challenges[i].Nonce {
			t.Fatal("replacement reused the retired nonce")
		}
		proof := sign(challenge)
		if raw, err := run("record-route-recovery", &proof); err != nil {
			t.Fatalf("replacement record: %v %s", err, raw)
		}
	}
	if raw, err := run("confirm-route-recovery", nil); err != nil {
		t.Fatalf("replacement confirmation: %v %s", err, raw)
	}
	cfg.RecoveryID = "route-round-1"
	refuse("confirm-route-recovery", nil, etcd.ErrNodeRecovery)
	refuse("confirm-node-recovery", nil, etcd.ErrNodeRecovery)
	unchanged, err := intent.Get(ctx, config.ETCD.Root+"/authority/writer-head")
	if err != nil || len(unchanged.Kvs) != 1 || unchanged.Header.Revision != sealed.Header.Revision || !bytes.Equal(unchanged.Kvs[0].Value, sealed.Kvs[0].Value) {
		t.Fatal("source recovery proof operations changed the sealed intent cluster")
	}
	cfg.RecoveryID, cfg.PreviousID = "route-round-3", "route-round-2"
	p := activation
	encoded := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	key := config.ETCD.Root + "/tenants/" + encoded(p.Target.Scope.TenantID) + "/nodes/" + encoded(p.Target.Scope.NodeID) +
		"/namespaces/" + encoded(p.Target.Scope.NamespaceID) + "/route-stages/receipts/" + encoded(p.OperationID)
	stored, err := intent.Get(ctx, key)
	if err != nil || len(stored.Kvs) != 1 {
		t.Fatal("missing original native history")
	}
	if _, err := intent.Put(ctx, key, string(stored.Kvs[0].Value)); err != nil {
		t.Fatal(err)
	}
	refuse("prepare-route-recovery", nil, etcd.ErrNodeRecovery)
	if deleted, err := intent.Delete(ctx, key); err != nil || deleted.Deleted != 1 {
		t.Fatal("missing native history negative did not delete the exact receipt")
	}
	refuse("prepare-route-recovery", nil, etcd.ErrCheckpointMismatch)
	t.Logf("formal mixed v2 source round bound both installed scopes and Work %s; actual mTLS/etcd maintenance, immutable challenge/receipt/aggregate replay, missing-node and forged/foreign/retired proof rejection, identical-byte metadata rewrite and missing history refusal passed; signatures and native observations in this run are fixtures, no native takeover or activation is claimed", activation.Assignment.Release.WorkID)
}
