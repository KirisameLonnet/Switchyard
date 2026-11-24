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

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
)

func serveTestSignedNodeRecovery(t *testing.T, ctx context.Context, dir string, config serveConfig, authority *clientv3.Client, roundPointer string, permit domain.InitialBlockPermit, reserve bool) {
	t.Helper()
	const first = "native-recovery-1"
	const next = "native-recovery-2"
	run := func(command, id, previous, proof string) ([]byte, error) {
		t.Helper()
		file := filepath.Join(dir, command+".json")
		writeServeTestJSON(t, file, nodeRecoveryConfig{Intent: config.ETCD, Recovery: config.Recovery, RecoveryID: id, PreviousID: previous})
		args := []string{command, "--config", file}
		if proof != "" {
			args = append(args, "--proof", proof)
		}
		return exec.CommandContext(ctx, "/tmp/switchyard", args...).CombinedOutput()
	}
	prepare := func(id, previous string) (etcd.NodeRecoveryRound, []byte) {
		t.Helper()
		raw, err := run("prepare-node-recovery", id, previous, "")
		var round etcd.NodeRecoveryRound
		if err != nil || json.Unmarshal(raw, &round) != nil || round.RecoveryID != id || len(round.Challenges) != 1 ||
			round.Challenges[0].Permit != permit || len(round.Challenges[0].Nonce) != 64 {
			t.Fatalf("did not prepare exact sealed recovery round: %v (%s)", err, raw)
		}
		return round, raw
	}
	requireError := func(command, id, previous, proof, expected string) {
		t.Helper()
		raw, err := run(command, id, previous, proof)
		if err == nil || !strings.Contains(string(raw), expected) {
			t.Fatalf("%s accepted an invalid recovery action: %v (%s)", command, err, raw)
		}
	}
	confirm := func(id string) []byte {
		t.Helper()
		raw, err := run("confirm-node-recovery", id, "", "")
		var result etcd.NodeRecoveryResult
		if err != nil || json.Unmarshal(raw, &result) != nil || result.RecoveryID != id || result.ConfirmedScopes != 1 ||
			len(result.EvidenceDigest) != 64 || len(result.CheckpointDigest) != 64 {
			t.Fatalf("could not confirm verified node scope: %v (%s)", err, raw)
		}
		return raw
	}
	waitFile := func(name string) string {
		t.Helper()
		file := "/tmp/" + name
		waitServeTest(t, ctx, nil, func() bool { _, err := os.Stat(file); return err == nil })
		return file
	}
	firstRound, firstRaw := prepare(first, "")
	if _, retry := prepare(first, ""); !bytes.Equal(firstRaw, retry) {
		t.Fatal("a lost preparation response did not recover the original nonce")
	}
	requireError("prepare-node-recovery", next, "incorrect-predecessor", "", etcd.ErrNodeRecovery.Error())
	requireError("confirm-node-recovery", first, "", "", etcd.ErrNodeRecoveryMissing.Error())
	writeServeTestFile(t, "/tmp/native-sealed", []byte("ready\n"))
	firstFile := waitFile("native-proof-1.json")
	var firstProof domain.SignedNodeRecovery
	if err := readAuthorizeInput(firstFile, &firstProof, 16<<10); err != nil || firstProof.Measurement.Challenge != firstRound.Challenges[0] {
		t.Fatal("the actual signed node proof did not bind the issued nonce")
	}
	tampered := firstProof
	tampered.Measurement.ObservedDigest = strings.Repeat("b", 64)
	bad := filepath.Join(dir, "altered-recovery-proof.json")
	writeServeTestJSON(t, bad, tampered)
	requireError("record-node-recovery", first, "", bad, domain.ErrNodeRecoveryProof.Error())
	for range 2 {
		if raw, err := run("record-node-recovery", first, "", firstFile); err != nil {
			t.Fatalf("could not record exact native signed proof: %v (%s)", err, raw)
		}
	}
	firstSummary := confirm(first)
	if !bytes.Equal(firstSummary, confirm(first)) {
		t.Fatal("verified scope replay was not stable")
	}
	t.Log("independent recovery refused missing and altered proofs, accepted the actual kernel watermark, and recovered exact duplicates")

	secondRound, _ := prepare(next, first)
	if firstRound.Challenges[0].Nonce == secondRound.Challenges[0].Nonce {
		t.Fatal("a new recovery round reused the old nonce")
	}
	requireError("confirm-node-recovery", first, "", "", etcd.ErrNodeRecovery.Error())
	requireError("record-node-recovery", first, "", firstFile, etcd.ErrNodeRecovery.Error())
	requireError("record-node-recovery", next, "", firstFile, domain.ErrNodeRecoveryProof.Error())
	requireError("confirm-node-recovery", next, "", "", etcd.ErrNodeRecoveryMissing.Error())
	writeServeTestFile(t, "/tmp/native-new-round", []byte("ready\n"))
	secondFile := waitFile("native-proof-2.json")
	if raw, err := run("record-node-recovery", next, "", secondFile); err != nil {
		t.Fatalf("could not record fresh native proof: %v (%s)", err, raw)
	}
	confirm(next)
	t.Log("a successor recovery round rejected the preceding receipt and verified a fresh native measurement")
	if reserve {
		return
	}
	if _, err := authority.Put(ctx, roundPointer, next); err != nil {
		t.Fatal(err)
	}
	requireError("confirm-node-recovery", next, "", "", etcd.ErrNodeRecovery.Error())
	t.Log("an out-of-band same-value rewrite could not reuse confirmation of an issued node recovery round")
}
