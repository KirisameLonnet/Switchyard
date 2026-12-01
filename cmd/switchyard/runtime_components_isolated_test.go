//go:build switchyard_isolated_test

package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"switchyard/internal/adapters/etcd"
)

func startSplitServeTestWorkers(t *testing.T, ctx context.Context, dir string, config serveConfig) serveConfig {
	t.Helper()
	ca, serverCert, serverKey, _, clientCert, clientKey := serveTestTLS(t, dir, "compiler")
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	const compilerAddress = "127.0.0.1:19443"
	startServeTestWorker(t, ctx, dir, componentCompiler, serveConfig{
		ProbeListen: "127.0.0.1:19091",
		Compiler: &serveCompiler{Listen: compilerAddress, ClientCAPEM: string(pem),
			TLSCertFile: serverCert, TLSKeyFile: serverKey, Concurrency: 2},
	})
	if len(config.RoutedCoordinator)+len(config.BindingCoordinator) == 0 {
		config.RoutedCoordinator = []etcd.RoutedResourceScope{{TenantID: "tenant-a", ResourceID: "policy"}}
	}
	startServeTestWorker(t, ctx, dir, componentCoordinator, serveConfig{
		ProbeListen: "127.0.0.1:19092", ETCD: config.ETCD, Recovery: config.Recovery,
		ReleaseObjects: config.ReleaseObjects, RoutedCoordinator: config.RoutedCoordinator, BindingCoordinator: config.BindingCoordinator,
	})
	config.Compiler = &serveCompiler{
		Endpoint: "https://" + compilerAddress, CAPEM: string(pem), TLSCertFile: clientCert, TLSKeyFile: clientKey,
	}
	config.RoutedCoordinator = nil
	config.BindingCoordinator = nil
	t.Log("compiler and coordinator started independently and exposed ready and metrics endpoints")
	return config
}

func startServeTestWorker(t *testing.T, ctx context.Context, dir string, component serveComponent, config serveConfig) {
	t.Helper()
	file := filepath.Join(dir, string(component)+".json")
	writeServeTestJSON(t, file, config)
	cmd := exec.CommandContext(ctx, "/tmp/switchyard", "serve", "--component", string(component), "--config", file)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Signal(syscall.SIGTERM) })
	waitServeTest(t, ctx, exited, func() bool { return serveTestReady(config.ProbeListen) })
	verifyServeTestOperations(t, ctx, config.ProbeListen)
}

func serveTestReady(address string) bool {
	client := http.Client{Timeout: time.Second}
	response, err := client.Get("http://" + address + "/readyz")
	if err != nil {
		return false
	}
	defer response.Body.Close()
	return response.StatusCode == http.StatusNoContent
}

func verifyServeTestOperations(t *testing.T, ctx context.Context, address string) {
	t.Helper()
	waitServeTest(t, ctx, nil, func() bool { return serveTestReady(address) })
	client := http.Client{Timeout: time.Second}
	response, err := client.Get("http://" + address + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil || response.StatusCode != http.StatusOK || !bytes.Contains(data, []byte("go_goroutines")) {
		t.Fatal("operations listener lacks process metrics")
	}
}
