//go:build switchyard_isolated_test && linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func stageMixedPFClient(t *testing.T, dir string, config serveConfig, serverPEM []byte, machines serveTestMachineCertificates, signers mixedReleaseSigners) {
	t.Helper()
	if err := os.Mkdir(pfGuestClientDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	guestPath := func(name string) string { return filepath.Join(pfGuestClientDirectory, name) }
	opnsenseAuthority := blockAuthorityConfig{Intent: config.ETCD, Recovery: config.Recovery}
	for label, endpoint := range map[string]*serveETCD{"intent": &opnsenseAuthority.Intent, "recovery": &opnsenseAuthority.Recovery.ETCD} {
		if len(endpoint.Endpoints) != 1 || !strings.HasPrefix(endpoint.Endpoints[0], "https://127.0.0.1:") {
			t.Fatal("expected an isolated loopback authority")
		}
		endpoint.Endpoints = []string{strings.Replace(endpoint.Endpoints[0], "127.0.0.1", "10.0.2.2", 1)}
		for _, suffix := range []string{"-node.pem", "-node-key.pem"} {
			name := label + suffix
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			writeServeTestFile(t, guestPath(name), raw)
			clear(raw)
		}
		endpoint.CertFile, endpoint.KeyFile = guestPath(label+"-node.pem"), guestPath(label+"-node-key.pem")
	}
	// The Linux and PF Work clients use different certificates and different
	// replica listeners. Their signing keys are registered by native scope.
	pfCert := machines.unassigned
	key, err := x509.MarshalPKCS8PrivateKey(pfCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	writeServeTestFile(t, guestPath("work.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pfCert.Certificate[0]}))
	writeServeTestFile(t, guestPath("work-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	_, port, err := net.SplitHostPort(pfReceiptSecond)
	if err != nil {
		t.Fatal(err)
	}
	receiver := nodeReceiptEndpoint{Address: net.JoinHostPort("10.0.2.2", port), CAPEM: string(serverPEM),
		CertFile: guestPath("work.pem"), KeyFile: guestPath("work-key.pem"), ServerName: "127.0.0.1"}
	writeServeTestJSON(t, guestPath("stage.json"), map[string]any{"authority": opnsenseAuthority, "scope": mixedPFScope, "receiver": receiver})
	management := startOPNsenseManagementProbe(t, dir)
	management.Device = "vtnet2"
	writeServeTestJSON(t, guestPath("management.json"), management)
	writeServeTestFile(t, guestPath("signing.seed"), signers.pf.Seed())
	writeServeTestFile(t, guestPath("ready"), []byte("ready\n"))
}

func verifyMixedNativeStages(t *testing.T, ctx context.Context, dir string, config serveConfig, intent, authority *clientv3.Client,
	first, second *http.Client, signers mixedReleaseSigners, release domain.RouteStageRelease,
	query string, artifact, serverPEM []byte, machines serveTestMachineCertificates,
	replicas routedSchedulingReplicas,
	inputs domain.CompilationInputs, candidate []byte,
) {
	t.Helper()
	var plan struct {
		SchemaVersion string                  `json:"schemaVersion"`
		Steps         []domain.NativePlanStep `json:"steps"`
	}
	if json.Unmarshal(artifact, &plan) != nil || plan.SchemaVersion != compiler.MixedRoutePlanSchemaV2 || len(plan.Steps) != 8 {
		t.Fatal("the formal Work must carry eight v2 native stage steps")
	}
	local := compiler.StagedRouteScope{RouteScope: compiler.RouteScope{NodeID: mixedLinuxScope.NodeID, NamespaceID: mixedLinuxScope.NamespaceID}, Platform: compiler.RoutePlatformLinux}
	projected, err := compiler.ProjectStagedRouteNodeArtifact(artifact, mixedLinuxScope.TenantID, local, release.PlanHash)
	if err != nil {
		t.Fatal(err)
	}
	native, _, err := compiler.VerifyStagedRouteNodeArtifact(projected, mixedLinuxScope.TenantID, local, domain.PrepareReturn, release.PlanHash)
	if err != nil || native.Linux == nil || native.Linux.Return == nil || len(native.Linux.Program.Routes) != 2 {
		t.Fatalf("dual-stack Linux projection must bind its own native routes and two PF transit returns: %v", err)
	}
	if os.Getenv("SWITCHYARD_MIXED_NATIVE_FAULT") == "linux-confirmed" {
		if len(native.Linux.Return.Gateways) != 2 || len(native.Linux.ReturnAttachments) != 2 || len(native.Linux.Return.Transit) != 0 {
			t.Fatal("reverse topology lost its complete routed attachment")
		}
	} else if len(native.Linux.Return.Transit) != 2 {
		t.Fatal("Linux projection lost its two PF transit returns")
	}
	stageLinuxReturnCredentials(t, dir, config, *native.Linux, serverPEM, machines, signers)
	writeServeTestFile(t, "/tmp/mixed-linux-start", []byte("ready\n"))
	fault := os.Getenv("SWITCHYARD_MIXED_NATIVE_FAULT")
	var interrupted domain.RouteStagePermit
	if fault == "linux-unsigned" || fault == "opnsense-unsigned" {
		interrupted = verifyMixedFirstReceiptGap(t, ctx, config, intent, first, second, query, release, fault)
	}

	encode := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	type recordedStage struct {
		permit   domain.RouteStagePermit
		issued   int64
		received int64
		digest   string
	}
	stages := make(map[string]recordedStage, 8)
	waitServeTestWithin(t, ctx, nil, 65*time.Second, "all native Linux and OPNsense signed stage receipts", func() bool {
		for _, side := range []struct {
			scope domain.NodeRecoveryScope
			key   ed25519.PrivateKey
		}{{mixedLinuxScope, signers.linux}, {mixedPFScope, signers.pf}} {
			root := mixedStagePrefix(config.ETCD.Root, side.scope)
			rows, err := intent.Get(ctx, root+"current/", clientv3.WithPrefix(), clientv3.WithLimit(5))
			if err != nil || len(rows.Kvs) > 4 {
				t.Fatalf("invalid native stage state for %s: %v", side.scope.NodeID, err)
			}
			for _, row := range rows.Kvs {
				var current struct{ Permit domain.RouteStagePermit }
				p := &current.Permit
				if json.Unmarshal(row.Value, &current) != nil || !p.Valid() || p.Target.Scope != side.scope || p.Assignment.Release != release ||
					p.Assignment.Fence != 1 || p.AttemptFence != uint64(row.Version) || !strings.HasPrefix(p.OperationID, "stage-auto-") {
					t.Fatalf("unexpected automatic permit for %s", side.scope.NodeID)
				}
				if fault == "opnsense-unsigned" && p.Target == interrupted.Target {
					if p.Equal(interrupted) {
						continue
					}
					if p.Assignment != interrupted.Assignment || p.AttemptFence <= interrupted.AttemptFence || p.OperationID == interrupted.OperationID {
						t.Fatal("PF recovery must renew the original release under a higher attempt fence")
					}
				} else if p.AttemptFence != 1 {
					if fault == "linux-unsigned" || fault == "opnsense-unsigned" {
						t.Fatalf("unexpected restarted attempt for %s %s", side.scope.NodeID, p.Target.Stage)
					}
					// Normal bounded attempts may expire while another native stage
					// runs. Accept only the current authorized permit, whose release,
					// assignment, row version and signed receipt are verified here.
					t.Logf("authorized retry for %s %s at attempt fence %d", side.scope.NodeID, p.Target.Stage, p.AttemptFence)
				}
				proofRows, err := intent.Get(ctx, root+"receipts/"+encode(p.OperationID))
				if err != nil || len(proofRows.Kvs) > 1 {
					t.Fatalf("invalid native receipt record for %s: %v", p.Target.StepID, err)
				}
				if len(proofRows.Kvs) == 0 {
					continue
				}
				proofRow := proofRows.Kvs[0]
				var receipt domain.SignedRouteStageReceipt
				signer := domain.NodeRecoverySigner{Scope: side.scope, PublicKey: encode(string(side.key.Public().(ed25519.PublicKey)))}
				if json.Unmarshal(proofRow.Value, &receipt) != nil || receipt.Verify(*p, signer) != nil || proofRow.Version != 1 || proofRow.CreateRevision <= row.ModRevision {
					t.Fatalf("invalid signature, binding or ordering for %s", p.Target.StepID)
				}
				if _, recorded := stages[p.Target.StepID]; !recorded && p.Target.Stage == domain.ActivateIngress {
					t.Logf("native %s activation signed by %s: %s", p.Target.Platform, signer.PublicKey, proofRow.Value)
				}
				stages[p.Target.StepID] = recordedStage{*p, row.ModRevision, proofRow.CreateRevision, receipt.Receipt.ObservationDigest}
			}
		}
		return len(stages) == len(plan.Steps)
	})
	if fault == "opnsense-unsigned" {
		nodes := newMixedStageNodeClients(t, serverPEM, machines)
		for _, client := range nodes.authorized[mixedPFScope] {
			_, err := client.ClaimRouteStage(ctx, &v1.ClaimRouteStageRequest{Permit: []byte(testJSON(t, interrupted))})
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("expired PF permit was not refused by the formal Work endpoint: %v", err)
			}
		}
		t.Logf("both Work listeners rejected the expired PF attempt %d after signing the original Work at attempt %d",
			interrupted.AttemptFence, stages[interrupted.Target.StepID].permit.AttemptFence)
	} else if fault == "linux-unsigned" {
		if !stages[interrupted.Target.StepID].permit.Equal(interrupted) {
			t.Fatal("the restarted Linux follower did not resume the exact live permit")
		}
		t.Logf("restarted Linux signed the exact interrupted attempt %s without changing its fence", interrupted.OperationID)
	}
	for _, step := range plan.Steps {
		observed := stages[step.ID]
		if observed.permit.Target.StepID != step.ID || observed.permit.Target.Scope.NodeID != step.NodeID ||
			observed.permit.Target.Stage != step.Stage || observed.permit.Target.ProgramDigest != step.ArtifactDigest ||
			len(observed.permit.Prerequisites) != len(step.Prerequisites) {
			t.Fatalf("stage receipt does not bind authorized step %s", step.ID)
		}
		for i, dependency := range step.Prerequisites {
			pin := observed.permit.Prerequisites[i]
			if pin.Identity.StepID != dependency || pin.ReadyRevision < stages[dependency].received || pin.ReadyRevision >= observed.issued {
				t.Fatalf("stage %s was issued before signed readiness for %s", step.ID, dependency)
			}
		}
		t.Logf("native stage %s permit revision=%d signed receipt revision=%d observation=%s", step.ID, observed.issued, observed.received, observed.digest)
	}
	for index, client := range []*http.Client{first, second} {
		waitServeTestWithin(t, ctx, nil, 12*time.Second, "replica's native two-node confirmation", func() bool {
			code, raw := serveTestRequest(t, ctx, client, http.MethodGet, "/v1/commit-work"+query, nil, false)
			var response v1.GetCommitWorkResponse
			if code != http.StatusOK || protojson.Unmarshal(raw, &response) != nil {
				return false
			}
			status := response.GetRoutedInstallation()
			confirmed := v1.RoutedInstallationPhase_ROUTED_INSTALLATION_PHASE_CONFIRMED
			if response.GetWorkId() != release.WorkID || response.GetPlanHash() != release.PlanHash ||
				status.GetPhase() != confirmed || status.GetDesiredRevision() != release.Revision || len(status.GetNodes()) != 2 {
				return false
			}
			for i, scope := range []domain.NodeRecoveryScope{mixedLinuxScope, mixedPFScope} {
				node := status.GetNodes()[i]
				if node.GetPhase() != confirmed || node.GetConfirmedRevision() != release.Revision || node.GetNodeId() != scope.NodeID ||
					node.GetNamespaceId() != scope.NamespaceID || len(node.GetObservedDigest()) != 64 {
					return false
				}
			}
			t.Logf("replica %d confirmed both actual native installations for %s PlanHash %s", index+1, release.WorkID, release.PlanHash)
			return true
		})
	}
	writeServeTestFile(t, "/tmp/mixed-work-confirmed", []byte("confirmed\n"))
	if fault == "recovery-source" || mixedNativeTakeover() {
		var sealed *mixedRecoverySeal
		prepare := func() {
			if !mixedNativeTakeover() {
				return
			}
			sealed = sealMixedRecoveryStores(t, ctx, dir, config, intent)
			raw, err := os.ReadFile("/proc/" + strconv.Itoa(replicas.intent.Pid) + "/cmdline")
			if err != nil {
				t.Fatal(err)
			}
			sealed.retiredIntentArgs = strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
		}
		verifyMixedNativeRecoverySource(t, ctx, dir, config, authority, replicas.intent, signers, release, artifact, prepare)
		if mixedNativeTakeover() {
			verifyMixedTakeoverAuthority(t, ctx, dir, config, intent, signers, "native-route-recovery-1", newMixedStageNodeClients(t, serverPEM, machines), first, second, replicas, inputs, candidate, sealed)
		}
	}
	if fault == "upgrade" {
		verifyMixedNativeRevisions(t, ctx, dir, config, intent, first, second, signers, release, inputs, candidate, replicas, newMixedStageNodeClients(t, serverPEM, machines))
	}
	if fault == "opnsense-confirmed" || fault == "linux-confirmed" {
		faultScope, faultKey := mixedPFScope, signers.pf
		if fault == "linux-confirmed" {
			faultScope, faultKey = mixedLinuxScope, signers.linux
		}
		var activePF recordedStage
		for _, observed := range stages {
			if observed.permit.Target.Scope == faultScope && observed.permit.Target.Stage == domain.ActivateIngress {
				activePF = observed
				break
			}
		}
		if activePF.received == 0 {
			t.Fatal("the mixed conflict fixture requires the actual confirmed downstream activation")
		}
		verifyMixedConfirmedNativeDrift(t, ctx, config, intent, first, second, faultKey.Public().(ed25519.PublicKey),
			query, release, activePF.permit, activePF.received, newMixedStageNodeClients(t, serverPEM, machines), dir, replicas, fault == "linux-confirmed")
	}
	waitServeTestWithin(t, ctx, nil, 25*time.Second, "approved and denied mixed native traffic", func() bool {
		_, err := os.Stat("/tmp/mixed-packets-verified")
		return err == nil
	})
}
