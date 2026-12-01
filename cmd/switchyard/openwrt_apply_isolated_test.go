//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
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

func stageOpenWrtGuest(t *testing.T, ctx context.Context, dir string, config serveConfig, scope domain.NodeRecoveryScope, files map[string]string,
	signingSeed []byte, stageReport func(string),
) {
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
	if stageReport != nil {
		writeServeTestFile(t, filepath.Join(openWrtGuestDir, "routed-signing.seed"), signingSeed)
		stageReport(openWrtGuestDir)
	}
	if os.Getenv("SWITCHYARD_OPENWRT_TEST_APPLY") == "routed-lease" {
		program := domain.OpenWrtRoutedProgram{SchemaVersion: domain.OpenWrtRoutedProgramVersion, Lease: lease,
			Ingress: "swy-lan", Egress: "eth2", Mark: 0x100, Mask: 0xff00,
			Sources: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8:1::/64")},
			Pairs: []domain.OpenWrtRoutedPair{
				{Source: netip.MustParseAddr("10.0.0.42"), Destination: netip.MustParseAddr("203.0.113.20"), Gateway: netip.MustParseAddr("198.51.100.2")},
				{Source: netip.MustParseAddr("2001:db8:1::42"), Destination: netip.MustParseAddr("2001:db8:99::20"), Gateway: netip.MustParseAddr("2001:db8:2::2")},
			}}
		fragment := compiler.RenderOpenWrtFW4Routed(program)
		if len(fragment) == 0 {
			t.Fatal("the isolated routed program could not be rendered")
		}
		writeServeTestFile(t, filepath.Join(openWrtGuestDir, "routed-fixture.nft"), fragment)
		writeServeTestJSON(t, filepath.Join(openWrtGuestDir, "routed-program.json"), program)
	}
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
	files["capabilities"] = testJSON(t, compiler.OpenWrtForwardCapabilities{Schema: compiler.OpenWrtForwardCapabilitiesSchema, Nodes: []compiler.OpenWrtForwardCapability{{
		NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID, System: observed.Native.Version,
		Target: observed.Native.Target, Lease: lease, Expected: prior, NeutralClassifier: os.Getenv("SWITCHYARD_OPENWRT_TEST_APPLY") == "routed-lease",
	}}})
}

func verifyOpenWrtLiveApplication(t *testing.T, ctx context.Context, permit domain.InitialBlockPermit, awaitReport func()) {
	t.Helper()
	writeServeTestFile(t, openWrtLiveIssued, []byte("issued\n"))
	awaitReport()
	waitServeTestWithin(t, ctx, nil, 75*time.Second, "actual OpenWrt native application or recovery", func() bool {
		_, err := os.Stat(openWrtLiveResult)
		return err == nil
	})
	var reported struct {
		Phase          string                    `json:"phase"`
		Receipt        *agent.OpenWrtBlockResult `json:"receipt"`
		LocalChange    bool                      `json:"independentLocalChange"`
		PacketWitness  bool                      `json:"packetWitness"`
		UCIWitness     bool                      `json:"uciWitness"`
		LuCIWitness    bool                      `json:"luciWitness"`
		NativeHealth   bool                      `json:"nativeHealth"`
		BeforeIfIndex  int                       `json:"originalIfindex"`
		AfterIfIndex   int                       `json:"recreatedIfindex"`
		OldBoot        string                    `json:"oldBoot"`
		NewBoot        string                    `json:"newBoot"`
		ElapsedSeconds int                       `json:"elapsedSeconds"`
	}
	raw, err := os.ReadFile(openWrtLiveResult)
	if err != nil || json.Unmarshal(raw, &reported) != nil || !reported.LocalChange {
		t.Fatalf("bad native recovery result: %s (%v)", raw, err)
	}
	profile := os.Getenv("SWITCHYARD_OPENWRT_TEST_APPLY")
	if profile == "confirmed-reboot" || profile == "pending-reboot" {
		if len(reported.OldBoot) != 36 || len(reported.NewBoot) != 36 || reported.OldBoot == reported.NewBoot {
			t.Fatalf("the same physical guest did not reboot: %s", raw)
		}
	}
	switch profile {
	case "normal", "", "signed-receipt", "successor", "confirmed-reboot", "traffic", "traffic-uci", "traffic-luci", "health", "routed-lease":
		p := reported.Receipt
		if reported.Phase != "verified" || p == nil || p.WorkID != permit.ReleaseWorkID || p.OperationID != permit.OperationID ||
			p.PlanHash != permit.PlanHash || p.TargetRevision != permit.TargetRevision || len(p.ActiveChainDigest) != 64 || len(p.ManagementDigest) != 64 {
			t.Fatalf("native receipt failed to bind the real official Work: %s", raw)
		}
		switch profile {
		case "routed-lease":
			if !reported.UCIWitness || !reported.PacketWitness {
				t.Fatalf("missing native OpenWrt route lease and packet evidence: %s", raw)
			}
			t.Log("actual UCI/netifd lookup and terminal plus static next hop were observed in both address families; missing live terminal and staged UCI were rejected")
		case "traffic", "traffic-uci", "traffic-luci":
			if !reported.PacketWitness {
				t.Fatalf("the native IPv4/IPv6 forwarding witness did not complete: %s", raw)
			}
			if profile == "traffic-luci" && !reported.LuCIWitness {
				t.Fatalf("the native LuCI Apply and readback did not complete: %s", raw)
			}
			if profile == "traffic-uci" && !reported.UCIWitness {
				t.Fatalf("the native UCI reload and readback did not complete: %s", raw)
			}
			t.Log("actual isolated IPv4 and IPv6 endpoints verified native fw4 source blocking, preserved allowed traffic and preserved independent native deny")
		case "confirmed-reboot":
			t.Logf("confirmed OpenWrt declaration and procd survived a full reboot %s to %s and an actual netifd down/up cycle", reported.OldBoot, reported.NewBoot)
		case "health":
			if !reported.NativeHealth || reported.BeforeIfIndex <= 0 || reported.AfterIfIndex <= 0 || reported.BeforeIfIndex == reported.AfterIfIndex {
				t.Fatalf("the product watcher did not verify rebuilt netifd and preserved ownership: %s", raw)
			}
			t.Logf("native OpenWrt recreated the managed L3 device (%d to %d) and procd verified recovery after netifd and declaration conflicts",
				reported.BeforeIfIndex, reported.AfterIfIndex)
		default:
			t.Log("signed OpenWrt guest installed the formal scoped Work with native fw4 reload and repeated the verified result")
		}
	case "timeout", "conflict", "pending-reboot":
		phase := "restored"
		if profile == "conflict" {
			phase = "conflict"
		}
		if reported.Phase != phase || reported.Receipt != nil {
			t.Fatalf("native local recovery failed to reach %s: %s", phase, raw)
		}
		if profile == "pending-reboot" {
			if reported.ElapsedSeconds <= 0 || reported.ElapsedSeconds >= 30 {
				t.Fatalf("native boot did not restore the interrupted batch before its activation deadline: %s", raw)
			}
			t.Logf("procd restored the pending OpenWrt batch after full reboot %s to %s in %ds, retaining an independent UCI edit", reported.OldBoot, reported.NewBoot, reported.ElapsedSeconds)
		} else {
			t.Logf("actual procd watch reached %s after interrupted native activation, isolated management loss and an independent UCI edit", phase)
		}
	default:
		t.Fatalf("unknown OpenWrt live profile %q", profile)
	}
}
