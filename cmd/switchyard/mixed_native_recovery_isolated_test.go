//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func verifyMixedNativeRecoverySource(t *testing.T, ctx context.Context, dir string, config serveConfig, authority *clientv3.Client, oldIntent *os.Process,
	signers mixedReleaseSigners, release domain.RouteStageRelease, artifact []byte, beforeStop ...func(),
) {
	t.Helper()
	const recoveryID = "native-route-recovery-1"
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	prefix := config.Recovery.HeadKey + "/route-recovery/" + encode(config.Recovery.Epoch) + "/"
	keys := []string{config.Recovery.HeadKey, config.Recovery.HeadKey + "/epochs/" + encode(config.Recovery.Epoch),
		config.Recovery.HeadKey + "/checkpoints/" + encode(config.Recovery.Epoch), prefix + "current"}
	for _, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
		keys = append(keys, prefix+"rounds/"+encode(recoveryID)+"/challenge/"+encode(scope.TenantID)+"/"+encode(scope.NodeID)+"/"+encode(scope.NamespaceID))
	}
	for _, key := range keys {
		if _, err := authority.RoleGrantPermission(ctx, "fixture-node", key, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	operator := filepath.Join(dir, "mixed-native-checkpoint.json")
	writeServeTestJSON(t, operator, authorityCheckpointConfig{maintenanceConfig: maintenanceConfig{Intent: config.ETCD, Recovery: config.Recovery}})
	for _, command := range []string{"maintenance", "checkpoint-authority"} {
		if raw, err := exec.CommandContext(ctx, "/tmp/switchyard", command, "--config", operator).CombinedOutput(); err != nil {
			t.Fatalf("native route source %s: %v %s", command, err, raw)
		}
	}
	file := filepath.Join(dir, "mixed-native-route-recovery.json")
	writeServeTestJSON(t, file, nodeRecoveryConfig{Intent: config.ETCD, Recovery: config.Recovery, RecoveryID: recoveryID})
	raw, err := exec.CommandContext(ctx, "/tmp/switchyard", "prepare-route-recovery", "--config", file).CombinedOutput()
	var round etcd.RouteRecoveryRound
	if err != nil || json.Unmarshal(raw, &round) != nil || len(round.Challenges) != 2 {
		t.Fatalf("native route source round: %v %s", err, raw)
	}
	for _, prepare := range beforeStop {
		prepare()
	}
	if oldIntent == nil || oldIntent.Kill() != nil {
		t.Fatal("could not stop the actual original intent etcd")
	}
	waitServeTestWithin(t, ctx, nil, 3*time.Second, "the source etcd process owner to reap the SIGKILLed process", func() bool {
		return oldIntent.Signal(syscall.Signal(0)) != nil
	})
	t.Log("original intent etcd was SIGKILLed and reaped after the independently recorded source challenge; native inspection must use the independent authority and exact local projection")
	for _, side := range []struct {
		name     string
		scope    domain.NodeRecoveryScope
		platform compiler.RoutePlatform
		key      ed25519.PrivateKey
	}{{"linux", mixedLinuxScope, compiler.RoutePlatformLinux, signers.linux}, {"pf", mixedPFScope, compiler.RoutePlatformOPNsense, signers.pf}} {
		projected, err := compiler.ProjectStagedRouteNodeArtifact(artifact, side.scope.TenantID,
			compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: side.scope.NodeID, NamespaceID: side.scope.NamespaceID}, Platform: side.platform}, release.PlanHash)
		if err != nil {
			t.Fatal(err)
		}
		writeServeTestFile(t, "/tmp/mixed-native-recovery-"+side.name+"-projection.json", projected)
		if side.name == "pf" {
			// Only this non-secret test projection is served on the container's
			// private loopback. Its original signed digest is checked by the node.
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/projection" {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write(projected)
			}))
			t.Cleanup(server.Close)
			writeServeTestFile(t, "/tmp/mixed-native-recovery-pf-url", []byte(strings.Replace(server.URL, "127.0.0.1", "10.0.2.2", 1)+"/projection\n"))
		}
	}
	writeServeTestFile(t, "/tmp/mixed-native-recovery-ready", []byte("ready\n"))
	for _, side := range []struct {
		name  string
		scope domain.NodeRecoveryScope
		key   ed25519.PrivateKey
	}{{"linux", mixedLinuxScope, signers.linux}, {"pf", mixedPFScope, signers.pf}} {
		proofFile := "/tmp/mixed-native-recovery-" + side.name + ".json"
		var proof domain.SignedRouteRecovery
		waitServeTestWithin(t, ctx, nil, 50*time.Second, "the actual "+side.name+" locked native recovery proof", func() bool {
			return readAuthorizeInput(proofFile, &proof, 256<<10) == nil
		})
		var challenge domain.RouteRecoveryChallenge
		for _, expected := range round.Challenges {
			if expected.Activation.Receipt.Permit.Target.Scope == side.scope {
				challenge = expected
			}
		}
		identity := domain.NodeRecoverySigner{Scope: side.scope, PublicKey: base64.RawURLEncoding.EncodeToString(side.key.Public().(ed25519.PublicKey))}
		if proof.Verify(challenge, identity) != nil || challenge.Activation.Receipt.Permit.Assignment.Release != release {
			t.Fatal("the actual native recovery proof changed installed history")
		}
		for range 2 {
			if out, err := exec.CommandContext(ctx, "/tmp/switchyard", "record-route-recovery", "--config", file, "--proof", proofFile).CombinedOutput(); err != nil {
				t.Fatalf("native proof record: %v %s", err, out)
			}
		}
		t.Logf("actual %s locked native source recovery: %s", side.name, testJSON(t, proof))
	}
	confirmed, err := exec.CommandContext(ctx, "/tmp/switchyard", "confirm-route-recovery", "--config", file).CombinedOutput()
	var result etcd.RouteRecoveryResult
	if err != nil || json.Unmarshal(confirmed, &result) != nil || result.ConfirmedScopes != 2 || result.CheckpointDigest != round.CheckpointDigest {
		t.Fatalf("actual two-platform source recovery confirmation: %v %s", err, confirmed)
	}
	writeServeTestFile(t, "/tmp/mixed-native-recovery-checked", []byte("confirmed\n"))
	t.Log("actual Linux/BIRD/nft/RPDB and OPNsense/PF inspected the exact installed stages under native locks using scoped read-only independent-authority credentials; local proof replay and central signed aggregate passed; source proof grants no takeover or new writer permission")
}
