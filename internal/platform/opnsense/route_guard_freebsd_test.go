//go:build freebsd

package opnsense

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
	"switchyard/internal/domain"
)

func TestNativeRouteGuard(t *testing.T) {
	uuid := os.Getenv("SWITCHYARD_NATIVE_GUARD_RULE")
	if uuid == "" {
		t.Skip("requires the disposable native PF activation fixture")
	}
	ctx := t.Context()
	rule, err := ObserveScopedRule(ctx, uuid, "packet-lease", "SWY_PACKET_B")
	if err != nil || rule.Rule.CurrentGateway != rule.Rule.TargetGateway {
		t.Fatalf("exact active pass unavailable: %v", err)
	}
	baseline, err := os.ReadFile(os.Getenv("SWITCHYARD_NATIVE_GUARD_BASELINE"))
	var frozen domain.OPNsenseRuleEvidence
	if err != nil || json.Unmarshal(baseline, &frozen) != nil || !frozen.Valid() || frozen.Rule.UUID != uuid {
		t.Fatalf("missing original installed gateway choices: %v", err)
	}
	rule = frozen
	rules := []domain.OPNsenseRuleEvidence{rule}
	ingress := []IngressIdentity{{Device: rule.Rule.Device, Source: rule.Rule.Source}}
	lock, err := os.OpenFile(GatewayJournalDirectory+"/.lock", os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	before, err := ObserveRouteGuard(ctx, rules, ingress, false)
	if err != nil {
		t.Fatal(err)
	}
	probe := func(source string, port int, want string) {
		t.Helper()
		command := exec.CommandContext(ctx, "/usr/sbin/jexec", "swy-ingress", "/mnt/probe/pf-traffic", "connect", fmt.Sprintf("%s:%d", source, port), want)
		if raw, err := command.CombinedOutput(); err != nil {
			t.Fatalf("native packet %s %s: %v %s", source, want, err, raw)
		}
	}
	probe("192.0.2.42", 45200, "swy-exit-b")
	probe("192.0.2.44", 45201, "swy-exit-a")
	if n, err := CheckGatewayStates(ctx, rules); err != nil || n == 0 {
		raw, _ := query(ctx, "/sbin/pfctl", "-P", "-vv", "-s", "states")
		t.Logf("isolated native states: %s", raw)
		t.Fatalf("missing actual managed states: %d %v", n, err)
	}
	if err := SetRouteGuard(ctx, lock, rules, true); err != nil {
		t.Fatalf("guard model: %v", err)
	}
	if _, err := ObserveRouteGuard(ctx, rules, ingress, true); err == nil {
		t.Fatal("model-only disable was mistaken for active PF protection")
	}
	transition, err := ObserveRouteGuardTransition(ctx, rules, ingress)
	if err != nil || !transition.ModelProtected || transition.Native.Protected || transition.Native != before {
		t.Fatalf("model-save crash boundary lost the exact predecessor PF: %+v %v", transition, err)
	}
	if err := ReloadGatewayPF(ctx, lock); err != nil {
		t.Fatal(err)
	}
	held, err := ObserveRouteGuard(ctx, rules, ingress, true)
	if err != nil || held.UnmanagedDigest != before.UnmanagedDigest || held.ModelDigest != before.ModelDigest || held.PFDigest == before.PFDigest {
		t.Fatalf("protection scope changed: %+v %v", held, err)
	}
	if err := ClearGuardedStates(ctx, lock, rules, ingress); err != nil {
		t.Fatalf("scoped state retirement: %v", err)
	}
	probe("192.0.2.42", 45202, "blocked")
	probe("192.0.2.43", 45203, "blocked")
	probe("192.0.2.44", 45204, "swy-exit-a")
	if err := SetRouteGuard(ctx, lock, rules, true); err != nil {
		t.Fatalf("exact protected model retry: %v", err)
	}
	if err := SetRouteGuard(ctx, lock, rules, false); err != nil {
		t.Fatalf("resume model: %v", err)
	}
	if _, err := ObserveRouteGuard(ctx, rules, ingress, false); err == nil {
		t.Fatal("model-only resume was mistaken for active PF")
	}
	transition, err = ObserveRouteGuardTransition(ctx, rules, ingress)
	if err != nil || transition.ModelProtected || !transition.Native.Protected || transition.Native != held {
		t.Fatalf("resume-save crash boundary lost the protected PF: %+v %v", transition, err)
	}
	if err := ReloadGatewayPF(ctx, lock); err != nil {
		t.Fatal(err)
	}
	resumed, err := ObserveRouteGuard(ctx, rules, ingress, false)
	if err != nil || resumed != before {
		t.Fatalf("resume changed original model or independent PF: %+v %v", resumed, err)
	}
	probe("192.0.2.42", 45205, "swy-exit-b")
	probe("192.0.2.43", 45206, "blocked")
	probe("192.0.2.44", 45207, "swy-exit-a")
	t.Logf("native PF disabled and resumed the exact leased pass, retired its states, preserved independent PF and verified real forwarded packets: %+v", resumed)
}
