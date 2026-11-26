//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"switchyard/internal/agent"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

const openWrtGuestDir = "/tmp/swy-openwrt-node"
const openWrtLiveObservation = "/tmp/swy-openwrt-observation.json"
const openWrtLiveIssued = "/tmp/swy-openwrt-issued"
const openWrtLiveResult = "/tmp/swy-openwrt-result.json"

func stageOpenWrtGuest(t *testing.T, ctx context.Context, dir string, config serveConfig, scope domain.NodeRecoveryScope, files map[string]string) {
	t.Helper()
	if err := os.Mkdir(openWrtGuestDir, 0700); err != nil {
		t.Fatal(err)
	}
	lease := domain.OpenWrtForwardLease{LeaseID: "probe", NetworkInterface: "swy_probe"}
	reader := nodeOpenWrtConfig{Authority: blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}, Scope: scope,
		Lease: lease, OperationID: "openwrt-issue"}
	for label, endpoint := range map[string]*serveETCD{"intent": &reader.Authority.Intent, "recovery": &reader.Authority.Recovery.ETCD} {
		if len(endpoint.Endpoints) != 1 {
			t.Fatal("OpenWrt guest fixture needs one local authority listener")
		}
		local, err := url.Parse(endpoint.Endpoints[0])
		if err != nil || local.Hostname() != "127.0.0.1" {
			t.Fatal("OpenWrt guest fixture needs the isolated loopback authority")
		}
		local.Host = net.JoinHostPort("10.0.2.2", local.Port())
		endpoint.Endpoints = []string{local.String()}
		for _, name := range []string{label + "-node.pem", label + "-node-key.pem"} {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			writeServeTestFile(t, filepath.Join(openWrtGuestDir, name), data)
			clear(data)
		}
		endpoint.CertFile = filepath.Join(openWrtGuestDir, label+"-node.pem")
		endpoint.KeyFile = filepath.Join(openWrtGuestDir, label+"-node-key.pem")
	}
	writeServeTestJSON(t, filepath.Join(openWrtGuestDir, "node.json"), reader)
	probe := startOPNsenseManagementProbe(t, dir)
	writeServeTestJSON(t, filepath.Join(openWrtGuestDir, "management.json"), openwrt.ManagementPath{Network: "swy_mgmt", Source: probe.Source,
		Endpoint: probe.Endpoint, TLSName: probe.TLSName, CAPEM: probe.CAPEM, PeerKeyDigest: probe.PeerKeyDigest})
	writeServeTestFile(t, filepath.Join(openWrtGuestDir, "ready"), []byte("ready\n"))
	waitServeTestWithin(t, ctx, nil, 100*time.Second, "actual OpenWrt native observation", func() bool {
		_, err := os.Stat(openWrtLiveObservation)
		return err == nil
	})
	var observed openwrt.FW4ForwardObservation
	if readAuthorizeInput(openWrtLiveObservation, &observed, 256<<10) != nil || observed.LeaseID != lease.LeaseID ||
		observed.Network.Section != lease.NetworkInterface || observed.Network.L3Device != "swy-lan" ||
		observed.Native.Version != "25.12.6" || observed.Native.Target != "x86/64" {
		t.Fatal("guest did not return its exact native lease and platform state")
	}
	prior := domain.OpenWrtForwardBlockPrior{L3Device: observed.Network.L3Device, NetworkDigest: observed.Native.NetworkConfigDigest,
		FirewallDigest: observed.Native.FirewallConfigDigest, DefinitionsDigest: observed.DefinitionsDigest,
		JumpDigest: observed.JumpDigest, ActiveChainDigest: observed.ActiveChainDigest}
	if !prior.Valid() {
		t.Fatal("native lease returned malformed digest")
	}
	files["inventory"] = strings.ReplaceAll(files["inventory"], `"eth0"`, `"`+prior.L3Device+`"`)
	files["capabilities"] = testJSON(t, map[string]any{"schemaVersion": compiler.OpenWrtForwardCapabilitiesSchema, "nodes": []any{
		map[string]any{"nodeId": scope.NodeID, "namespaceId": scope.NamespaceID, "ownerTenant": scope.TenantID, "systemVersion": observed.Native.Version,
			"target": observed.Native.Target, "lease": lease, "expected": prior},
	}})
}

func verifyOpenWrtLiveApplication(t *testing.T, ctx context.Context, permit domain.InitialBlockPermit) {
	t.Helper()
	writeServeTestFile(t, openWrtLiveIssued, []byte("issued\n"))
	waitServeTestWithin(t, ctx, nil, 75*time.Second, "actual OpenWrt native application or recovery", func() bool {
		_, err := os.Stat(openWrtLiveResult)
		return err == nil
	})
	var reported struct {
		Phase       string                    `json:"phase"`
		Receipt     *agent.OpenWrtBlockResult `json:"receipt"`
		LocalChange bool                      `json:"independentLocalChange"`
	}
	raw, err := os.ReadFile(openWrtLiveResult)
	if err != nil || json.Unmarshal(raw, &reported) != nil || !reported.LocalChange {
		t.Fatalf("bad native recovery result: %s (%v)", raw, err)
	}
	switch profile := os.Getenv("SWITCHYARD_OPENWRT_TEST_APPLY"); profile {
	case "normal", "":
		p := reported.Receipt
		if reported.Phase != "verified" || p == nil || p.WorkID != permit.ReleaseWorkID || p.OperationID != permit.OperationID ||
			p.PlanHash != permit.PlanHash || p.TargetRevision != permit.TargetRevision || len(p.ActiveChainDigest) != 64 || len(p.ManagementDigest) != 64 {
			t.Fatalf("native receipt failed to bind the real official Work: %s", raw)
		}
		t.Log("signed OpenWrt guest installed the formal scoped Work with native fw4 reload and repeated the verified result")
	case "timeout", "conflict":
		phase := "restored"
		if profile == "conflict" {
			phase = "conflict"
		}
		if reported.Phase != phase || reported.Receipt != nil {
			t.Fatalf("native local recovery failed to reach %s: %s", phase, raw)
		}
		t.Logf("actual procd watch reached %s after interrupted native activation, isolated management loss and an independent UCI edit", phase)
	default:
		t.Fatalf("unknown OpenWrt live profile %q", profile)
	}
}
