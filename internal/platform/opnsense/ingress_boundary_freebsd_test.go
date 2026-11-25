//go:build freebsd

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"switchyard/internal/domain"
)

func TestNativeIngressBoundary(t *testing.T) {
	first, second := os.Getenv("SWITCHYARD_NATIVE_FIRST_RULE"), os.Getenv("SWITCHYARD_NATIVE_SECOND_RULE")
	if first == "" || second == "" {
		t.Skip("requires the isolated OPNsense scoped-batch guest fixture")
	}
	ctx := t.Context()
	leases := []domain.OPNsenseRuleLease{{UUID: first, Lease: "guest-lease"}, {UUID: second, Lease: "second-lease"}}
	observe := func() (rules []domain.OPNsenseRuleEvidence, ingress []IngressIdentity) {
		for _, lease := range leases {
			rule, err := ObserveScopedRule(ctx, lease.UUID, lease.Lease, "SWY_B")
			if err != nil {
				t.Fatal(err)
			}
			rules = append(rules, rule)
			ingress = append(ingress, IngressIdentity{rule.Rule.Device, rule.Rule.Source})
		}
		return rules, ingress
	}
	check := func(valid bool) {
		rules, ingress := observe()
		err := VerifyIngressBoundary(ctx, ingress, rules)
		if valid && err != nil || !valid && !errors.Is(err, ErrIngressBoundary) {
			t.Fatalf("native ingress boundary valid=%v: %v", valid, err)
		}
	}
	check(false) // The original live vendor rules have a broad default LAN pass.
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rules, _ := observe()
	var allow, guards []string
	for _, proof := range rules {
		line := strings.Split(active.root, "\n")[proof.PFRulePosition-1]
		allow = append(allow, line)
		guards = append(guards, fmt.Sprintf(`block drop in quick on %s %s from %s to any label "%s"`,
			proof.Rule.Device, proof.Rule.Family, proof.Rule.Source, hashObservation(proof.Rule.UUID)[:32]))
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if _, err := query(ctx, "/sbin/pfctl", "-f", "/tmp/rules.debug"); err != nil {
			t.Error(err)
		}
	})
	load := func(lines ...string) {
		candidate := strings.Join(lines, "\n") + "\n"
		if _, err := queryInput(ctx, strings.NewReader(candidate), "/sbin/pfctl", "-nf", "-"); err != nil {
			t.Fatalf("native fixture has invalid PF syntax: %v", err)
		}
		if _, err := queryInput(ctx, strings.NewReader(candidate), "/sbin/pfctl", "-f", "-"); err != nil {
			t.Fatalf("could not load isolated PF fixture: %v", err)
		}
	}
	const broad = `pass in quick on epair0a inet all keep state`
	load("set skip on lo0", allow[0], allow[1], guards[0], guards[1], broad)
	check(true)
	load("set skip on lo0", allow[0], broad, allow[1], guards[0], guards[1])
	check(false)
	load("set skip on { lo0 epair0a }", allow[0], allow[1], guards[0], guards[1], broad)
	check(false)
	load("set skip on lo0", "nat on epair0a inet from 192.0.2.42 to any -> 192.0.2.1", allow[0], allow[1], guards[0], guards[1], broad)
	check(false)
}
