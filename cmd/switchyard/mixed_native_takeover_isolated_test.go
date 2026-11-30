//go:build switchyard_isolated_test && linux

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"switchyard/internal/adapters/etcd"
)

func authorityClientForMixed(t *testing.T, ctx context.Context, cfg serveETCD) *clientv3.Client {
	t.Helper()
	transport, err := etcdClientTLS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, err := connectETCD(cfg.Endpoints, transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// Disposable node credentials are delivered only inside the network-none
// fixture over its private loopback and an unguessable, exact bundle URL.
// The native CLI independently pins the restored server and cluster identity.
func stageMixedNativeTakeover(t *testing.T, ctx context.Context, dir string, old serveConfig,
	recovery recoveryReservationConfig, node serveETCD, authority *clientv3.Client, round etcd.NodeTakeoverRound,
) {
	t.Helper()
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	prefix := old.Recovery.HeadKey + "/successors/" + enc(old.Recovery.Epoch) + "/node-takeover/routes/challenge/"
	permissions := []string{old.Recovery.HeadKey + "/epochs/" + enc(recovery.NextEpoch)}
	for _, c := range round.Routes {
		scope := c.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Scope
		permissions = append(permissions, prefix+enc(scope.TenantID)+"/"+enc(scope.NodeID)+"/"+enc(scope.NamespaceID))
	}
	for _, key := range permissions {
		if _, err := authority.RoleGrantPermission(ctx, "fixture-node", key, "", clientv3.PermissionType(clientv3.PermRead)); err != nil {
			t.Fatal(err)
		}
	}
	cert, err := os.ReadFile(node.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cert)
	key, err := os.ReadFile(node.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	for _, side := range []string{"linux", "pf"} {
		base := linuxStageFixture
		file := "first.json"
		if side == "pf" {
			base, file = pfGuestClientDirectory, "stage.json"
		}
		var values map[string]json.RawMessage
		raw, err := os.ReadFile(filepath.Join(base, file))
		if err != nil || json.Unmarshal(raw, &values) != nil {
			t.Fatal("missing actual native stage config", err)
		}
		var local blockAuthorityConfig
		if json.Unmarshal(values["authority"], &local) != nil {
			t.Fatal("invalid native authority config")
		}
		transport := node
		transport.CertFile, transport.KeyFile = filepath.Join(base, "restored-node.pem"), filepath.Join(base, "restored-node-key.pem")
		if side == "pf" {
			transport.Endpoints = []string{strings.Replace(node.Endpoints[0], "127.0.0.1", "10.0.2.2", 1)}
		}
		takeover := make(map[string]json.RawMessage, len(values)+4)
		for name, value := range values {
			takeover[name] = value
		}
		takeover["nextEpoch"] = json.RawMessage(testJSON(t, recovery.NextEpoch))
		takeover["recoveryId"] = json.RawMessage(testJSON(t, recovery.RecoveryID))
		takeover["restoredIntent"] = json.RawMessage(testJSON(t, transport))
		takeover["restoredIntentServerKeySha256"] = json.RawMessage(testJSON(t, recovery.RestoredServerKeys))
		local.Intent, local.Recovery.Epoch = transport, recovery.NextEpoch
		values["authority"] = json.RawMessage(testJSON(t, local))
		files := map[string][]byte{"takeover.json": []byte(testJSON(t, takeover)), "successor.json": []byte(testJSON(t, values)),
			"restored-node.pem": cert, "restored-node-key.pem": key}
		for _, c := range round.Routes {
			platform := c.Source.Measurement.Challenge.Activation.Receipt.Permit.Target.Platform
			if side == "linux" && platform == "linux" || side == "pf" && platform == "opnsense" {
				files["old-permit.json"] = []byte(testJSON(t, c.Source.Measurement.Challenge.Activation.Receipt.Permit))
			}
		}
		bundle := new(bytes.Buffer)
		archive := tar.NewWriter(bundle)
		for _, name := range []string{"takeover.json", "successor.json", "restored-node.pem", "restored-node-key.pem", "old-permit.json"} {
			content := files[name]
			if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(content))}); err != nil {
				t.Fatal(err)
			}
			if _, err := archive.Write(content); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		writeServeTestFile(t, "/tmp/mixed-native-takeover-"+side+".tar", bundle.Bytes())
		token := make([]byte, 24)
		if _, err := rand.Read(token); err != nil {
			t.Fatal(err)
		}
		path := "/bundle/" + hex.EncodeToString(token) + ".tar"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != path {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(bundle.Bytes())
		}))
		t.Cleanup(func() { server.Close(); clear(bundle.Bytes()) })
		url := server.URL + path
		if side == "pf" {
			url = strings.Replace(url, "127.0.0.1", "10.0.2.2", 1)
		}
		writeServeTestFile(t, "/tmp/mixed-native-takeover-"+side+"-url", []byte(url+"\n"))
	}
	writeServeTestFile(t, "/tmp/mixed-native-takeover-ready", []byte("ready\n"))
}

func restartMixedRetiredIntent(t *testing.T, ctx context.Context, dir string, sealed *mixedRecoverySeal, old serveConfig) {
	t.Helper()
	if sealed == nil || len(sealed.retiredIntentArgs) == 0 {
		t.Fatal("missing original intent process identity")
	}
	args := sealed.retiredIntentArgs
	command := exec.CommandContext(ctx, args[0], args[1:]...)
	log, err := os.OpenFile(filepath.Join(dir, "resurrected-intent.log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	command.Stdout, command.Stderr = log, log
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait(); _ = log.Close() }()
	t.Cleanup(func() { _ = command.Process.Kill() })
	client := authorityClientForMixed(t, ctx, old.ETCD)
	waitServeTestWithin(t, ctx, done, 6*time.Second, "actual retired intent resurrection", func() bool {
		probe, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		view, err := client.Get(probe, old.ETCD.Root+"/authority/writer-head")
		return err == nil && len(view.Kvs) == 1 && strings.HasPrefix(string(view.Kvs[0].Value), "maintenance:")
	})
	t.Log("the original SIGKILLed intent etcd restarted from its own original data after the independent successor was active")
}
