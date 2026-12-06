package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

func run() error {
	path := os.Args[1]
	if !strings.HasPrefix(path, "/tmp/TestIsolatedServeBrowser") {
		return fmt.Errorf("requires an isolated personal network configuration")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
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
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	if cfg.ETCD.Root != "/switchyard-serve" || len(cfg.ETCD.Endpoints) != 1 {
		return fmt.Errorf("wrong isolated database")
	}
	endpoint, err := url.Parse(cfg.ETCD.Endpoints[0])
	if err != nil || endpoint.Scheme != "https" || !net.ParseIP(endpoint.Hostname()).IsLoopback() {
		return fmt.Errorf("non-local endpoint")
	}
	ca := []byte(cfg.ETCD.CAPEM)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return fmt.Errorf("invalid CA")
	}
	cert, err := tls.LoadX509KeyPair(cfg.ETCD.CertFile, cfg.ETCD.KeyFile)
	if err != nil {
		return err
	}
	client, err := clientv3.New(clientv3.Config{Endpoints: cfg.ETCD.Endpoints,
		TLS:         &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		DialTimeout: 3 * time.Second})
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	scope := cfg.ETCD.Root + "/tenants/" + base64.RawURLEncoding.EncodeToString([]byte("tenant-a")) + "/resources/"
	keys, err := client.Get(ctx, scope, clientv3.WithPrefix(), clientv3.WithKeysOnly())
	if err != nil {
		return err
	}
	for _, entry := range keys.Kvs {
		key := string(entry.Key)
		if !strings.Contains(key, "/current-policy-preparation/jobs/") {
			continue
		}
		data, err := client.Get(ctx, key)
		if err != nil || len(data.Kvs) != 1 {
			return fmt.Errorf("read job: %v", err)
		}
		var rawJob struct {
			Job struct {
				JobID        string
				Scope        struct{ NodeID string }
				BaseRevision uint64
				OpenWrtMesh  *struct {
					IngressNetwork string
					EgressNetwork  string
					LocalNeutral   json.RawMessage
					Predecessor    json.RawMessage
				}
				OPNsenseMesh *struct{ PolicyRevision uint64 }
			}
		}
		if err := json.Unmarshal(data.Kvs[0].Value, &rawJob); err != nil {
			return err
		}
		job := rawJob.Job
		if job.OpenWrtMesh == nil && job.OPNsenseMesh == nil {
			continue
		}
		resultKey := strings.Replace(key, "/current-policy-preparation/jobs/", "/current-policy-preparation/results/", 1)
		data, err = client.Get(ctx, resultKey)
		if err != nil {
			return err
		}
		var rawResult struct {
			Result struct {
				FailureCode    string
				Capabilities   []byte
				FailureSummary string
			}
		}
		if len(data.Kvs) == 1 {
			if err := json.Unmarshal(data.Kvs[0].Value, &rawResult); err != nil {
				return err
			}
		}
		out := map[string]any{"jobId": job.JobID, "nodeId": job.Scope.NodeID, "baseRevision": job.BaseRevision,
			"reported": len(data.Kvs) == 1, "failureCode": rawResult.Result.FailureCode,
			"capabilitiesPresent": len(rawResult.Result.Capabilities) > 0, "failureSummary": rawResult.Result.FailureSummary}
		if job.OpenWrtMesh != nil {
			out["platform"] = "openwrt"
			out["ingressNetwork"] = job.OpenWrtMesh.IngressNetwork
			out["egressNetwork"] = job.OpenWrtMesh.EgressNetwork
			out["hasIndependentBaseline"] = len(job.OpenWrtMesh.LocalNeutral) > 0
			if len(rawResult.Result.Capabilities) > 0 {
				var caps struct {
					MeshLocalActive struct {
						Program struct {
							Routing struct{ Routes, ManagedSources json.RawMessage }
						}
					}
					Preparation struct {
						OriginalDefinitions                                                  []byte
						Expected                                                             map[string]string
						CandidateDefinitionsSHA256, CandidateFW4SHA256, ClassifierJumpSHA256 string
						PriorClassifierSHA256, PriorForwardSHA256, RoutingSHA256             string
						Candidate                                                            struct {
							Paths   json.RawMessage
							Program struct {
								Lease   struct{ LeaseID, NetworkInterface string }
								Routing struct{ Routes, ManagedSources json.RawMessage }
							}
						}
					}
				}
				if err := json.Unmarshal(rawResult.Result.Capabilities, &caps); err != nil {
					return err
				}
				p := caps.Preparation
				out["expected"] = p.Expected
				out["lease"] = p.Candidate.Program.Lease
				out["candidateDefinitionsSha256"] = p.CandidateDefinitionsSHA256
				out["candidateFw4Sha256"] = p.CandidateFW4SHA256
				out["classifierJumpSha256"] = p.ClassifierJumpSHA256
				out["priorClassifierSha256"] = p.PriorClassifierSHA256
				out["priorForwardSha256"] = p.PriorForwardSHA256
				out["routingSha256"] = p.RoutingSHA256
				out["paths"] = p.Candidate.Paths
				out["programRoutes"] = p.Candidate.Program.Routing.Routes
				out["programSources"] = p.Candidate.Program.Routing.ManagedSources
				out["retainedLocalRoutes"] = caps.MeshLocalActive.Program.Routing.Routes
				out["retainedLocalSources"] = caps.MeshLocalActive.Program.Routing.ManagedSources
				out["originalDefinitions"] = string(p.OriginalDefinitions)

			}
		} else {
			out["platform"] = "opnsense"
			out["policyRevision"] = job.OPNsenseMesh.PolicyRevision
		}
		if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
