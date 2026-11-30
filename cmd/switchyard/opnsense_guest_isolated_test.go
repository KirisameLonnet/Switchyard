//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"switchyard/internal/adapters/etcd"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

const pfLiveServeMode = "serve-opnsense-node"
const pfGuestClientDirectory = "/tmp/pf-node-client"
const pfGuestObservation = "/tmp/pf-release-observation.json"
const pfGuestRequest = "/tmp/pf-node-request.json"
const pfGuestResult = "/tmp/pf-node-result.json"
const pfGuestManagementDown = "/tmp/pf-management-down"
const pfGuestManagementDenied = "/tmp/pf-management-denied"
const pfGuestManagementUp = "/tmp/pf-management-up"
const pfGuestManagementRecovered = "/tmp/pf-management-recovered.json"
const pfGuestSignedReceipt = "/tmp/pf-gateway-signed.json"

func opnsenseSignedReceiptFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "sign-receipt" || opnsenseCurrentObservationFixture() || opnsenseReturnStageFixture()
}

func opnsenseReturnStageFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "stage-return"
}

func opnsenseCurrentObservationFixture() bool {
	switch os.Getenv("SWITCHYARD_PF_TEST_APPLY") {
	case "observe-receipt", "observe-readiness", "observe-successor", "observe-reboot", "observe-transport", "observe-ack-loss", "observe-follow", "observe-follow-expiry", "observe-follow-conflict":
		return true
	default:
		return false
	}
}

func opnsenseRebootFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "observe-reboot"
}

func opnsenseSuccessorFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "observe-successor"
}

func opnsenseReadinessFixture() bool {
	return os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "observe-readiness"
}

func stageOPNsenseGuest(t *testing.T, ctx context.Context, dir string, config serveConfig, signingSeed []byte, stageReport func(string)) {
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
	writeServeTestJSON(t, filepath.Join(pfGuestClientDirectory, "management.json"), startOPNsenseManagementProbe(t, dir))
	if opnsenseSignedReceiptFixture() {
		if len(signingSeed) != 32 {
			t.Fatal("OPNsense guest signing seed was not registered")
		}
		writeServeTestFile(t, filepath.Join(pfGuestClientDirectory, "routed-signing.seed"), signingSeed)
	}
	if stageReport != nil {
		stageReport(pfGuestClientDirectory)
	}
	writeServeTestFile(t, filepath.Join(pfGuestClientDirectory, "ready"), []byte("ready\n"))
	waitServeTestWithin(t, ctx, nil, 125*time.Second, "live OPNsense rules observation", func() bool {
		_, err := os.Stat(pfGuestObservation)
		return err == nil
	})
}

func startOPNsenseManagementProbe(t *testing.T, dir string) opnsense.ManagementPath {
	t.Helper()
	caPath, certPath, keyPath, pin, _, _ := serveTestTLS(t, dir, "pf-management")
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: 4 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if _, err := os.Stat(pfGuestManagementDown); !errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("isolated management endpoint stopped presenting TLS")
			}
			return &certificate, nil
		}}}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = server.Close() })
	return opnsense.ManagementPath{Device: "vtnet0", Source: netip.MustParseAddr("10.0.2.15"),
		Endpoint: netip.AddrPortFrom(netip.MustParseAddr("10.0.2.2"), uint16(listener.Addr().(*net.TCPAddr).Port)),
		TLSName:  "10.0.2.2", CAPEM: string(ca), PeerKeyDigest: pin}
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
		PlanHash         string `json:"planHash"`
		NodeFence        uint64 `json:"nodeFence"`
		Revision         uint64 `json:"revision"`
		ManagementDigest string `json:"managementPathSha256"`
		IngressVerified  bool   `json:"ingressRulesVerified"`
		Gateway          struct {
			ActiveRulesDigest string `json:"activeRulesSha256"`
			OriginalDigest    string `json:"originalRulesSha256"`
			CandidateDigest   string `json:"candidateRulesSha256"`
		} `json:"gatewayPreparation"`
	}
	raw, err := os.ReadFile(pfGuestResult)
	if err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.PlanHash != planHash || receipt.NodeFence != request.NodeFence ||
		receipt.IngressVerified != (os.Getenv("SWITCHYARD_PF_TEST_GUARDED") == "1") ||
		receipt.Revision != 1 || len(receipt.ManagementDigest) != 64 || len(receipt.Gateway.ActiveRulesDigest) != 64 || len(receipt.Gateway.OriginalDigest) != 64 ||
		len(receipt.Gateway.CandidateDigest) != 64 || receipt.Gateway.OriginalDigest == receipt.Gateway.CandidateDigest {
		t.Fatalf("formal OPNsense node did not report the current native plan preflight: %v", err)
	}
	t.Logf("shipped node-opnsense-prepare on live OPNsense verified current Work %s through both mTLS authorities", planHash)
	writeServeTestFile(t, pfGuestManagementDown, []byte("down\n"))
	waitServeTestWithin(t, ctx, nil, 12*time.Second, "management failure with functioning authority", func() bool {
		_, err := os.Stat(pfGuestManagementDenied)
		return err == nil
	})
	if err := os.Remove(pfGuestManagementDown); err != nil {
		t.Fatal(err)
	}
	writeServeTestFile(t, pfGuestManagementUp, []byte("up\n"))
	waitServeTestWithin(t, ctx, nil, 15*time.Second, "fresh management proof after restoration", func() bool {
		_, err := os.Stat(pfGuestManagementRecovered)
		return err == nil
	})
	recovered, err := os.ReadFile(pfGuestManagementRecovered)
	if err != nil || string(recovered) != string(raw) {
		t.Fatal("restored endpoint did not reproduce the same native and management proof")
	}
	t.Log("independent management TLS failed on the real endpoint while etcd still authorized Work, then recovered to the same observed path")
	if os.Getenv("SWITCHYARD_PF_TEST_APPLY") == "fail-reload" {
		const resultFile = "/tmp/pf-gateway-restored.json"
		waitServeTestWithin(t, ctx, nil, 55*time.Second, "native OPNsense reload failure and scoped restoration", func() bool {
			_, err := os.Stat(resultFile)
			return err == nil
		})
		var restored struct {
			Phase       string `json:"phase"`
			PlanHash    string `json:"planHash"`
			NodeFence   uint64 `json:"nodeFence"`
			RulesDigest string `json:"activeRulesSha256"`
		}
		data, err := os.ReadFile(resultFile)
		if err != nil || json.Unmarshal(data, &restored) != nil || restored.Phase != "restored" || restored.PlanHash != planHash ||
			restored.NodeFence != request.NodeFence || restored.RulesDigest != receipt.Gateway.ActiveRulesDigest {
			t.Fatal("formal OPNsense installer did not restore the exact pre-activation PF")
		}
	}
	if mode := os.Getenv("SWITCHYARD_PF_TEST_APPLY"); mode == "timeout-reload" || mode == "conflict-reload" {
		const resultFile = "/tmp/pf-gateway-timeout.json"
		waitServeTestWithin(t, ctx, nil, 65*time.Second, "offline OPNsense native timeout with independent rule", func() bool {
			_, err := os.Stat(resultFile)
			return err == nil
		})
		var restored struct {
			Phase       string `json:"phase"`
			PlanHash    string `json:"planHash"`
			NodeFence   uint64 `json:"nodeFence"`
			RulesDigest string `json:"activeRulesSha256"`
			LocalRule   string `json:"preservedRuleUUID"`
		}
		phase := "restored"
		if mode == "conflict-reload" {
			phase = "conflict"
		}
		data, err := os.ReadFile(resultFile)
		if err != nil || json.Unmarshal(data, &restored) != nil || restored.Phase != phase || restored.PlanHash != planHash ||
			restored.NodeFence != request.NodeFence || len(restored.RulesDigest) != 64 || restored.RulesDigest == receipt.Gateway.ActiveRulesDigest ||
			!domain.ValidOPNsenseRuleScope(restored.LocalRule, "fixture", "SWY_PACKET_A") {
			t.Fatal("OPNsense recovery did not report both the restored Work and preserved independent rule")
		}
	}
	if mode := os.Getenv("SWITCHYARD_PF_TEST_APPLY"); mode == "1" || mode == "crash-reload" || opnsenseSignedReceiptFixture() {
		const resultFile = "/tmp/pf-gateway-applied.json"
		waitServeTestWithin(t, ctx, nil, 55*time.Second, "formal OPNsense native applied and replayed", func() bool {
			_, err := os.Stat(resultFile)
			return err == nil
		})
		var applied struct {
			PlanHash         string `json:"planHash"`
			TargetRevision   uint64 `json:"targetRevision"`
			NodeFence        uint64 `json:"nodeFence"`
			OperationID      string `json:"operationId"`
			ManagementDigest string `json:"managementPathSha256"`
			RulesDigest      string `json:"activeRulesSha256"`
		}
		data, err := os.ReadFile(resultFile)
		if err != nil || json.Unmarshal(data, &applied) != nil || applied.PlanHash != planHash || applied.TargetRevision != receipt.Revision ||
			applied.NodeFence != receipt.NodeFence || applied.OperationID != request.OperationID || applied.ManagementDigest != receipt.ManagementDigest ||
			len(applied.RulesDigest) != 64 || applied.RulesDigest == receipt.Gateway.ActiveRulesDigest {
			t.Fatal("formal OPNsense installer did not return the verified native change")
		}
	}
}
