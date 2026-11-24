//go:build switchyard_isolated_test && linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

func serveTestTakeover(t *testing.T, ctx context.Context, dir, operator string, recovery recoveryReservationConfig) {
	t.Helper()
	run := func(command string, extra ...string) ([]byte, error) {
		args := append([]string{command, "--config", operator}, extra...)
		return exec.CommandContext(ctx, "/tmp/switchyard", args...).CombinedOutput()
	}
	raw, err := run("prepare-node-takeover")
	var round etcd.NodeTakeoverRound
	if err != nil || json.Unmarshal(raw, &round) != nil || len(round.Challenges) != 1 ||
		round.Challenges[0].NextEpoch != recovery.NextEpoch || round.Challenges[0].NextGeneration != 2 {
		t.Fatalf("could not prepare the actual node takeover: %v (%s)", err, raw)
	}
	if peer, err := run("prepare-node-takeover"); err != nil || !bytes.Equal(peer, raw) {
		t.Fatalf("takeover prepare replaced the exact issued challenge: %v (%s)", err, peer)
	}
	if reply, err := run("confirm-node-takeover"); err == nil || !strings.Contains(string(reply), etcd.ErrNodeRecoveryMissing.Error()) {
		t.Fatalf("unacknowledged node progress was accepted: %v (%s)", err, reply)
	}
	var old nodeActivationConfig
	if err := readAuthorizeInput(nativeTestDir+"/node.json", &old, 128<<10); err != nil {
		t.Fatal(err)
	}
	bundle := nativeTestDir + "/takeover"
	if err := os.Mkdir(bundle, 0700); err != nil {
		t.Fatal(err)
	}
	cluster := recovery.RestoredIntent
	for _, name := range []string{"reserve-matching-node.pem", "reserve-matching-node-key.pem"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		writeServeTestFile(t, filepath.Join(bundle, name), raw)
	}
	cluster.CertFile = bundle + "/reserve-matching-node.pem"
	cluster.KeyFile = bundle + "/reserve-matching-node-key.pem"
	next := nodeTakeoverConfig{nodeActivationConfig: old, NextEpoch: recovery.NextEpoch,
		RestoredIntent: cluster, RestoredServerKeys: recovery.RestoredServerKeys}
	writeServeTestJSON(t, bundle+"/config.json", next)
	next.NextEpoch = "foreign-epoch"
	writeServeTestJSON(t, bundle+"/foreign.json", next)
	writeServeTestFile(t, "/tmp/native-takeover-ready", []byte("ready\n"))
	proofPath := "/tmp/native-takeover-proof.json"
	waitServeTestWithin(t, ctx, nil, 24*time.Second, "native takeover proof from the disposable node", func() bool {
		_, err := os.Stat(proofPath)
		return err == nil
	})
	var proof domain.SignedNodeTakeover
	if err := readAuthorizeInput(proofPath, &proof, 16<<10); err != nil || proof.Measurement.Challenge != round.Challenges[0] {
		t.Fatal("native node did not return the issued successor challenge")
	}
	tampered := proof
	tampered.Signature = strings.Repeat("X", 86)
	forged := filepath.Join(dir, "forged-takeover.json")
	writeServeTestJSON(t, forged, tampered)
	if reply, err := run("record-node-takeover", "--receipt", forged); err == nil || !strings.Contains(string(reply), domain.ErrNodeRecoveryProof.Error()) {
		t.Fatalf("altered node takeover signature was accepted: %v (%s)", err, reply)
	}
	for i := 0; i < 2; i++ {
		if reply, err := run("record-node-takeover", "--receipt", proofPath); err != nil {
			t.Fatalf("could not persist actual node takeover: %v (%s)", err, reply)
		}
	}
	confirmed, err := run("confirm-node-takeover")
	var result etcd.NodeTakeoverResult
	if err != nil || json.Unmarshal(confirmed, &result) != nil || result.ConfirmedScopes != 1 ||
		result.NextEpoch != recovery.NextEpoch || result.NextGeneration != 2 || result.ReservationDigest != round.Challenges[0].ReservationDigest ||
		len(result.EvidenceDigest) != 64 || result.StagedIntent != round.Challenges[0].StagedIntentDigest {
		t.Fatalf("actual durable takeover did not produce complete recovery evidence: %v (%s)", err, confirmed)
	}
	if retry, err := run("confirm-node-takeover"); err != nil || !bytes.Equal(confirmed, retry) {
		t.Fatalf("takeover confirmation did not recover the existing result: %v (%s)", err, retry)
	}
	t.Log("the independent authority rejected missing and altered acknowledgements and durably confirmed the restored nodes")
}
