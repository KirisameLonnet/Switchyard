//go:build freebsd

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

// This test exercises the native executor with a real formally installed
// activation. Its in-memory guard authorizer deliberately tests the executor
// boundary only; it is not evidence of controller conflict authorization.
func TestNativeOPNsenseGuardJournal(t *testing.T) {
	input := os.Getenv("SWITCHYARD_NATIVE_GUARD_EXECUTOR")
	if input == "" {
		t.Skip("requires the disposable native PF activation fixture")
	}
	var fixture struct {
		Projection []byte `json:"projection"`
	}
	raw, err := os.ReadFile(input)
	if err != nil || json.Unmarshal(raw, &fixture) != nil {
		t.Fatalf("native projection unavailable: %v", err)
	}
	seed, err := os.ReadFile(os.Getenv("SWITCHYARD_NATIVE_GUARD_KEY"))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatal("fixture signing key unavailable")
	}
	key := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	defer clear(key)
	raw, err = os.ReadFile(os.Getenv("SWITCHYARD_NATIVE_GUARD_MANAGEMENT"))
	var management opnsense.ManagementPath
	if err != nil || json.Unmarshal(raw, &management) != nil {
		t.Fatalf("native management configuration unavailable: %v", err)
	}
	files, err := filepath.Glob(opnsense.GatewayJournalDirectory + "/route-activate-*.json")
	if err != nil || len(files) != 1 {
		t.Fatal("one real activation required")
	}
	activationBytes, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var stage opnsenseStageActivation
	if json.Unmarshal(activationBytes, &stage) != nil || stage.Proof == nil {
		t.Fatal("real local activation proof missing")
	}
	permit := stage.Permit
	guardPath := opnsense.GatewayJournalDirectory + "/" + opnsenseGuardFile(permit)
	if _, err := os.Stat(guardPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("native executor fixture requires no prior guard change")
	}
	nativePath := opnsense.GatewayJournalDirectory + "/" + opnsenseJournalName
	nativeBytes, err := os.ReadFile(nativePath)
	if err != nil {
		t.Fatal(err)
	}
	var native opnsenseJournalRecord
	if json.Unmarshal(nativeBytes, &native) != nil {
		t.Fatal("native journal unavailable")
	}
	assignment, err := opnsenseGuardAssignment(stage, native, fixture.Projection)
	if err != nil {
		t.Fatal(err)
	}
	before, err := opnsense.ObserveRouteGuard(t.Context(), assignment.Rules, assignment.Ingress, false)
	if err != nil {
		t.Fatal(err)
	}
	probe := func(source string, port int, want string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "/usr/sbin/jexec", "swy-ingress", "/mnt/probe/pf-traffic", "connect", fmt.Sprintf("%s:%d", source, port), want)
		if raw, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("guard executor packet %s %s: %v %s", source, want, err, raw)
		}
	}
	const networkLoss = "isolated authority unavailable after native model save"
	for i, action := range []string{"protect", "resume"} {
		target := action == "protect"
		digest, _ := stage.Proof.Digest()
		now := time.Now().UTC()
		change := domain.RouteStageGuardChange{SchemaVersion: domain.RouteStageGuardChangeVersion, Target: permit.Target, ReceiptDigest: digest,
			Fence: uint64(i + 1), Action: action, IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(45 * time.Second).Format(time.RFC3339Nano)}
		if target {
			change.ConflictDigest = strings.Repeat("a", 64)
		}
		calls := 0
		interrupt := true
		authorize := func(ctx context.Context, proof domain.SignedRouteStageReceipt, current *domain.RouteStageGuardChange) (domain.RouteStageGuardChange, []byte, error) {
			if !change.Matches(proof) {
				return domain.RouteStageGuardChange{}, nil, domain.ErrRouteStagePermit
			}
			if current != nil {
				calls++
				if *current != change {
					return domain.RouteStageGuardChange{}, nil, domain.ErrRouteStagePermit
				}
				if interrupt && calls == 2 {
					return domain.RouteStageGuardChange{}, nil, errors.New(networkLoss)
				}
			}
			return change, fixture.Projection, nil
		}
		if _, err := ChangeOPNsenseRouteGuard(t.Context(), management, permit, key, action, authorize); err == nil || !strings.Contains(err.Error(), networkLoss) {
			t.Fatalf("%s did not stop after the persisted model and before PF activation: %v", action, err)
		}
		state, err := opnsense.ObserveRouteGuardTransition(t.Context(), assignment.Rules, assignment.Ingress)
		if err != nil || state.ModelProtected != target || state.Native.Protected == target {
			t.Fatalf("%s save boundary was not retained: %+v %v", action, state, err)
		}
		// Local guard freshness must remain possible while the resume model
		// is saved but its old protected PF still controls real traffic.
		if !target {
			proof, err := ObserveOPNsenseRouteGuard(t.Context(), permit, key, func(context.Context, domain.SignedRouteStageReceipt) ([]byte, error) { return fixture.Projection, nil })
			if err != nil || proof.Observation.ForwardingDigest != state.Native.PFDigest {
				t.Fatalf("pending resume starved local protection freshness: %v", err)
			}
		}
		interrupt = false
		calls = 0
		if state, err := ChangeOPNsenseRouteGuard(t.Context(), management, permit, key, action, authorize); err != nil || state == "" {
			t.Fatalf("%s recovery failed: %v", action, err)
		}
		path := opnsense.GatewayJournalDirectory + "/" + opnsenseGuardFile(permit)
		checkpoint, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var record opnsenseGuardRecord
		if json.Unmarshal(checkpoint, &record) != nil || record.Result == nil || record.ResultSignature == "" {
			t.Fatal("guard result was not signed durably")
		}
		tampered := record
		result := *record.Result
		tampered.Result = &result
		tampered.Result.Native.ModelDigest = strings.Repeat("0", 64)
		forged, _ := json.Marshal(tampered)
		if err := os.WriteFile(path, forged, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ChangeOPNsenseRouteGuard(t.Context(), management, permit, key, action, authorize); !errors.Is(err, ErrJournal) {
			t.Fatalf("forged %s result was accepted: %v", action, err)
		}
		if err := os.WriteFile(path, checkpoint, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ChangeOPNsenseRouteGuard(t.Context(), management, permit, key, action, authorize); err != nil {
			t.Fatalf("exact %s replay failed: %v", action, err)
		}
		want := "swy-exit-b"
		if target {
			want = "blocked"
		}
		probe("192.0.2.42", 45300+i*3, want)
		probe("192.0.2.43", 45301+i*3, "blocked")
		probe("192.0.2.44", 45302+i*3, "swy-exit-a")
	}
	after, err := opnsense.ObserveRouteGuard(t.Context(), assignment.Rules, assignment.Ingress, false)
	if err != nil || after != before {
		t.Fatalf("explicit resume changed frozen PF or independent rules: %+v %v", after, err)
	}
	for path, want := range map[string][]byte{files[0]: activationBytes, nativePath: nativeBytes} {
		current, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(current, want) {
			t.Fatalf("guard change replaced original installation history: %s %v", filepath.Base(path), err)
		}
	}
	// Restore this private fixture's original formal-node scenario. These
	// test-only authorizations were never published by its real controller.
	if err := os.Remove(guardPath); err != nil {
		t.Fatal(err)
	}
	t.Log("native OPNsense guard executor recovered model-only protect and resume interruptions, retained signed original installation history, refused forged result checkpoints and preserved actual independent traffic; controller guard admission is tested separately")
}
