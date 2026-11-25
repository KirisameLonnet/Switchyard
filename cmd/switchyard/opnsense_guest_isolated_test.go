//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"switchyard/internal/adapters/etcd"
)

const pfLiveServeMode = "serve-opnsense-node"
const pfGuestClientDirectory = "/tmp/pf-node-client"
const pfGuestObservation = "/tmp/pf-release-observation.json"
const pfGuestRequest = "/tmp/pf-node-request.json"
const pfGuestResult = "/tmp/pf-node-result.json"

func stageOPNsenseGuest(t *testing.T, ctx context.Context, dir string, config serveConfig) {
	t.Helper()
	if err := os.Mkdir(pfGuestClientDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	reader := nodeOPNsensePlanConfig{Authority: blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}}
	for label, authority := range map[string]*serveETCD{"intent": &reader.Authority.Intent, "recovery": &reader.Authority.Recovery.ETCD} {
		if len(authority.Endpoints) != 1 {
			t.Fatal("guest fixture requires one loopback listener per authority")
		}
		endpoint, err := url.Parse(authority.Endpoints[0])
		if err != nil || endpoint.Hostname() != "127.0.0.1" {
			t.Fatal("guest fixture requires authority listener inside the loopback-only container")
		}
		endpoint.Host = net.JoinHostPort("10.0.2.2", endpoint.Port())
		authority.Endpoints = []string{endpoint.String()}
		for _, name := range []string{label + "-node.pem", label + "-node-key.pem"} {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			writeServeTestFile(t, filepath.Join(pfGuestClientDirectory, name), raw)
			clear(raw)
		}
		authority.CertFile = filepath.Join(pfGuestClientDirectory, label+"-node.pem")
		authority.KeyFile = filepath.Join(pfGuestClientDirectory, label+"-node-key.pem")
	}
	writeServeTestJSON(t, filepath.Join(pfGuestClientDirectory, "node.json"), reader)
	writeServeTestFile(t, filepath.Join(pfGuestClientDirectory, "ready"), []byte("ready\n"))
	waitServeTestWithin(t, ctx, nil, 125*time.Second, "live OPNsense rules observation", func() bool {
		_, err := os.Stat(pfGuestObservation)
		return err == nil
	})
}

func verifyOPNsenseGuestPreparation(t *testing.T, ctx context.Context, request etcd.OPNsensePlanRequest, planHash string) {
	t.Helper()
	writeServeTestJSON(t, pfGuestRequest+".tmp", request)
	if err := os.Rename(pfGuestRequest+".tmp", pfGuestRequest); err != nil {
		t.Fatal(err)
	}
	waitServeTestWithin(t, ctx, nil, 30*time.Second, "live OPNsense node prepare and rejection", func() bool {
		_, err := os.Stat(pfGuestResult)
		return err == nil
	})
	var receipt struct {
		PlanHash  string `json:"planHash"`
		NodeFence uint64 `json:"nodeFence"`
		Revision  uint64 `json:"revision"`
		Gateway   struct {
			ActiveRulesDigest string `json:"activeRulesSha256"`
			OriginalDigest    string `json:"originalRulesSha256"`
			CandidateDigest   string `json:"candidateRulesSha256"`
		} `json:"gatewayPreparation"`
	}
	raw, err := os.ReadFile(pfGuestResult)
	if err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.PlanHash != planHash || receipt.NodeFence != request.NodeFence ||
		receipt.Revision != 1 || len(receipt.Gateway.ActiveRulesDigest) != 64 || len(receipt.Gateway.OriginalDigest) != 64 ||
		len(receipt.Gateway.CandidateDigest) != 64 || receipt.Gateway.OriginalDigest == receipt.Gateway.CandidateDigest {
		t.Fatalf("formal OPNsense node did not report the current native plan preflight: %v", err)
	}
	t.Logf("shipped node-opnsense-prepare on live OPNsense verified current Work %s through both mTLS authorities", planHash)
}
