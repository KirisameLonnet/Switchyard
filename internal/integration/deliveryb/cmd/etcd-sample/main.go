package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/status"
)

func run() error {
	if len(os.Args) != 2 || !strings.HasPrefix(os.Args[1], "/tmp/TestIsolatedServeBrowser") {
		return fmt.Errorf("requires an isolated browser test configuration")
	}
	var cfg struct {
		ETCD struct {
			Endpoints []string
			Root      string
			CAPEM     string
			CertFile  string `json:"clientCertFile"`
			KeyFile   string `json:"clientKeyFile"`
		}
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	if cfg.ETCD.Root != "/switchyard-serve" || len(cfg.ETCD.Endpoints) != 1 {
		return fmt.Errorf("unexpected etcd scope")
	}
	endpoint, err := url.Parse(cfg.ETCD.Endpoints[0])
	if err != nil || endpoint.Scheme != "https" || !net.ParseIP(endpoint.Hostname()).IsLoopback() {
		return fmt.Errorf("unexpected etcd endpoint")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(cfg.ETCD.CAPEM)) {
		return fmt.Errorf("invalid etcd CA")
	}
	cert, err := tls.LoadX509KeyPair(cfg.ETCD.CertFile, cfg.ETCD.KeyFile)
	if err != nil {
		return err
	}
	tlsConfig := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	db, err := clientv3.New(clientv3.Config{Endpoints: cfg.ETCD.Endpoints, TLS: tlsConfig, DialTimeout: 2 * time.Second})
	if err != nil {
		return err
	}
	defer db.Close()
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}, Timeout: 3 * time.Second}
	defer httpClient.CloseIdleConnections()
	names := []string{"etcd_disk_wal_fsync_duration_seconds", "etcd_disk_backend_commit_duration_seconds",
		"etcd_server_slow_apply_total", "etcd_server_proposals_pending", "etcd_server_proposals_failed_total",
		"etcd_server_has_leader", "etcd_server_leader_changes_seen_total", "etcd_server_apply_duration_seconds_",
		"etcd_server_quota_backend_bytes", "etcd_mvcc_db_total_size_in_bytes", "etcd_network_peer_round_trip_time_seconds",
		"grpc_server_handled_total{", "grpc_server_handling_seconds_"}
	exit, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	out := json.NewEncoder(os.Stdout)
	for {
		start := time.Now()
		ctx, cancel := context.WithTimeout(exit, 3*time.Second)
		result, txnErr := db.Txn(ctx).Then(clientv3.OpGet(cfg.ETCD.Root + "/__read_only_latency_probe__")).Commit()
		cancel()
		code := status.Code(txnErr)
		if errors.Is(txnErr, context.DeadlineExceeded) {
			code = status.FromContextError(txnErr).Code()
		}
		sample := map[string]any{"at": start.UTC(), "txnMs": float64(time.Since(start)) / float64(time.Millisecond), "txnGRPC": code.String()}
		if stats, err := os.ReadFile("/sys/fs/cgroup/cpu.stat"); err == nil {
			sample["containerCPUStat"] = string(stats)
		}
		if pressure, err := os.ReadFile("/sys/fs/cgroup/cpu.pressure"); err == nil {
			sample["containerCPUPressure"] = string(pressure)
		}
		if result != nil {
			sample["revision"] = result.Header.Revision
			sample["cluster"] = fmt.Sprintf("%x", result.Header.ClusterId)
			sample["member"] = fmt.Sprintf("%x", result.Header.MemberId)
			sample["raftTerm"] = result.Header.RaftTerm
		}
		beginScrape := time.Now()
		stats, scrapeErr := httpClient.Get(endpoint.String() + "/metrics")
		sample["metricsHTTPMs"] = float64(time.Since(beginScrape)) / float64(time.Millisecond)
		if scrapeErr == nil {
			sample["metricsHTTP"] = stats.StatusCode
			values := make([]string, 0, 80)
			scanner := bufio.NewScanner(stats.Body)
			for scanner.Scan() {
				line := scanner.Text()
				if strings.HasPrefix(line, "grpc_server_") && !strings.Contains(line, `grpc_method="Txn"`) {
					continue
				}
				for _, name := range names {
					if strings.HasPrefix(line, name) {
						values = append(values, line)
						break
					}
				}
			}
			stats.Body.Close()
			sample["metrics"] = values
			if scanner.Err() != nil {
				sample["metricsError"] = "body-read"
			}
		} else {
			sample["metricsError"] = "request-failed"
		}
		if err := out.Encode(sample); err != nil {
			return err
		}
		select {
		case <-ticker.C:
		case <-exit.Done():
			return nil
		}
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
