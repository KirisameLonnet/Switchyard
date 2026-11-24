//go:build switchyard_isolated_test

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

type isolatedQuorum struct {
	name      string
	client    *clientv3.Client
	endpoints []string
	processes []*os.Process
}

func startServeTestQuorum(t *testing.T, ctx context.Context, dir, label string) (serveETCD, *clientv3.Client, string, []*os.Process) {
	t.Helper()
	return startServeTestQuorumAs(t, ctx, dir, label, "", label+"-quorum", label+"-quorum-client")
}

func startServeTestQuorumAs(t *testing.T, ctx context.Context, dir, label, snapshot, credentialLabel, principal string) (serveETCD, *clientv3.Client, string, []*os.Process) {
	t.Helper()
	caPath, certificate, key, peerDigest, clientCertificate, clientKey := serveTestTLSAs(t, dir, credentialLabel, principal)
	const members = 3
	var reservations []net.Listener
	reserve := func() string {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		reservations = append(reservations, listener)
		t.Cleanup(func() { _ = listener.Close() })
		return "https://" + listener.Addr().String()
	}
	var names, peers, endpoints, seeds [members]string
	for i := range members {
		names[i] = fmt.Sprintf("%s-%d", label, i+1)
		peers[i], endpoints[i] = reserve(), reserve()
		seeds[i] = names[i] + "=" + peers[i]
	}
	for _, reservation := range reservations {
		if err := reservation.Close(); err != nil {
			t.Fatal(err)
		}
	}
	exited := make(chan error, members)
	processes := make([]*os.Process, 0, members)
	initialCluster, token := strings.Join(seeds[:], ","), label+"-three-members"
	if snapshot != "" {
		for i, name := range names {
			restore := exec.CommandContext(ctx, "/tmp/etcdutl", "snapshot", "restore", snapshot, "--name="+name,
				"--initial-cluster="+initialCluster, "--initial-advertise-peer-urls="+peers[i], "--initial-cluster-token="+token,
				"--data-dir="+filepath.Join(dir, name))
			restore.Stderr = os.Stderr
			if err := restore.Run(); err != nil {
				t.Fatalf("could not restore quorum member %q: %v", name, err)
			}
		}
	}
	for i := range members {
		cmd := exec.CommandContext(ctx, "/tmp/etcd",
			"--name="+names[i], "--data-dir="+filepath.Join(dir, names[i]),
			"--listen-client-urls="+endpoints[i], "--advertise-client-urls="+endpoints[i],
			"--listen-peer-urls="+peers[i], "--initial-advertise-peer-urls="+peers[i],
			"--initial-cluster="+initialCluster, "--initial-cluster-token="+token,
			"--trusted-ca-file="+caPath, "--client-cert-auth=true", "--cert-file="+certificate, "--key-file="+key,
			"--peer-trusted-ca-file="+caPath, "--peer-client-cert-auth=true", "--peer-cert-file="+certificate, "--peer-key-file="+key,
			"--log-level=error")
		cmd.Env = append(os.Environ(), "GOMAXPROCS=2")
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { exited <- cmd.Wait() }()
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		processes = append(processes, cmd.Process)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	config := serveETCD{Endpoints: endpoints[:], CAPEM: string(caPEM), CertFile: clientCertificate, KeyFile: clientKey}
	transport, err := etcdClientTLS(config)
	if err != nil {
		t.Fatal(err)
	}
	client, err := connectETCD(config.Endpoints, transport)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	waitServeTest(t, ctx, exited, func() bool {
		check, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
		defer cancel()
		roster, err := client.MemberList(check)
		if err != nil || len(roster.Members) != members {
			return false
		}
		for _, endpoint := range endpoints {
			state, err := client.Status(check, endpoint)
			if err != nil || state.Leader == 0 || state.Header.ClusterId != roster.Header.ClusterId {
				return false
			}
		}
		_, err = client.Get(check, "/fixture")
		return err == nil
	})
	return config, client, peerDigest, processes
}

func saveServeTestIntentSnapshot(t *testing.T, ctx context.Context, cfg serveETCD, client *clientv3.Client, path string) {
	t.Helper()
	if len(cfg.Endpoints) == 1 {
		saveServeTestSnapshot(t, ctx, client, path)
		return
	}
	var endpoint string
	waitServeTest(t, ctx, nil, func() bool {
		for _, peer := range cfg.Endpoints {
			probe, stop := context.WithTimeout(ctx, time.Second)
			result, err := client.Status(probe, peer)
			stop()
			if err == nil && result.Leader != 0 && result.Header.MemberId == result.Leader {
				endpoint = peer
				return true
			}
		}
		return false
	})
	tlsConfig, err := etcdClientTLS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	leader, err := connectETCD([]string{endpoint}, tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer leader.Close()
	// A linear read pins the relevant commit before the leader snapshot.
	if _, err := leader.Get(ctx, cfg.Root+"/authority/writer-head"); err != nil {
		t.Fatal(err)
	}
	saveServeTestSnapshot(t, ctx, leader, path)
}

func serveTestQuorumFailure(t *testing.T, ctx context.Context, browser *http.Client, readPath string, benchmarkIntent, replay []byte, quorums []isolatedQuorum) {
	t.Helper()
	encode := base64.StdEncoding.EncodeToString(benchmarkIntent)
	readVersion := func(expected int) (bool, int, string) {
		t.Helper()
		code, body := serveTestRequest(t, ctx, browser, http.MethodGet, readPath, nil, false)
		var version struct {
			Revision   string `json:"revision"`
			IntentJSON string `json:"intentJson"`
		}
		ok := code == http.StatusOK && json.Unmarshal(body, &version) == nil &&
			version.Revision == strconv.Itoa(expected) && version.IntentJSON == encode
		return ok, code, version.Revision
	}
	verifyIntent := func(expected int) {
		t.Helper()
		if ok, code, revision := readVersion(expected); !ok {
			t.Fatalf("wanted expected intent version %d and bytes, got status %d and version %s", expected, code, revision)
		}
	}
	for i, cluster := range quorums {
		if len(cluster.endpoints) != 3 || len(cluster.processes) != 3 {
			t.Fatal("quorum exercise requires three actual members")
		}
		expected := i + 1
		change := []byte(testJSON(t, map[string]any{
			"tenantId": "tenant-a", "resourceId": "policy", "requestId": "after-" + cluster.name,
			"idempotencyKey": "quorum-" + cluster.name, "expectedRevision": strconv.Itoa(expected), "intentJson": encode,
		}))
		var followers []*os.Process
		for member, endpoint := range cluster.endpoints {
			check, cancel := context.WithTimeout(ctx, time.Second)
			status, err := cluster.client.Status(check, endpoint)
			cancel()
			if err != nil {
				t.Fatal("cannot find current leader before quorum injection")
			}
			if status.Header.MemberId != status.Leader {
				followers = append(followers, cluster.processes[member])
			}
		}
		if len(followers) != 2 {
			t.Fatalf("%s did not report two followers", cluster.name)
		}
		for _, follower := range followers {
			defer follower.Signal(syscall.SIGCONT)
		}
		if err := followers[0].Signal(syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		consecutive := 0
		waitServeTest(t, ctx, nil, func() bool {
			ok, status, revision := readVersion(expected)
			if !ok {
				if status != http.StatusServiceUnavailable {
					t.Fatalf("%s first fault returned %d at version %s", cluster.name, status, revision)
				}
				consecutive = 0
				return false
			}
			consecutive++
			return consecutive == 3
		})
		if err := followers[1].Signal(syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		for _, request := range []struct {
			method, path string
			body         []byte
		}{
			{http.MethodGet, readPath, nil},
			{http.MethodPost, "/v1/intent:submit", change},
			{http.MethodPost, "/v1/intent:submit", replay},
		} {
			if code, _ := serveTestRequest(t, ctx, browser, request.method, request.path, request.body, request.method == http.MethodPost); code != http.StatusServiceUnavailable {
				t.Fatalf("%s minority %s %s returned %d", cluster.name, request.method, request.path, code)
			}
		}
		check, cancel := context.WithTimeout(ctx, time.Second)
		_, err := quorums[1-i].client.Get(check, "/fixture")
		cancel()
		if err != nil {
			t.Fatalf("%s outage disrupted the other independent cluster: %v", cluster.name, err)
		}
		for _, follower := range followers {
			if err := follower.Signal(syscall.SIGCONT); err != nil {
				t.Fatal(err)
			}
		}
		waitServeTest(t, ctx, nil, func() bool {
			check, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
			defer cancel()
			_, err := cluster.client.Get(check, "/fixture")
			return err == nil
		})
		verifyIntent(expected)
		if code, _ := serveTestRequest(t, ctx, browser, http.MethodPost, "/v1/intent:submit", change, true); code != http.StatusOK {
			t.Fatalf("%s majority recovered, fresh submission returned %d", cluster.name, code)
		}
		verifyIntent(expected + 1)
		t.Logf("%s three-member cluster tolerated one follower loss, closed fresh writes, reads and replay in minority, and recovered without a partial write", cluster.name)
	}
}
