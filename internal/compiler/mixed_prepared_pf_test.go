package compiler

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"switchyard/internal/domain"
)

func TestPreparedPFPolicyKeepsEgressesScopedToSignedSource(t *testing.T) {
	type route struct {
		id, source, destination, gateway string
	}
	ipv4 := route{"ipv4", "10.66.20.11/32", "203.0.113.90/32", "10.65.0.1"}
	ipv6 := route{"ipv6", "fd00:66:20::11/128", "2001:db8:90::90/128", "fd00:65::1"}
	conflict := route{"other-ipv4", ipv4.source, "203.0.113.91/32", "10.65.0.2"}
	for _, tt := range []struct {
		name        string
		routes      []route
		crossFamily bool
		valid       bool
	}{
		{name: "single IPv4 source", routes: []route{ipv4}, valid: true},
		{name: "one role and egress with two address families", routes: []route{ipv4, ipv6}, valid: true},
		{name: "same source and egress with conflicting gateways", routes: []route{ipv4, conflict}},
		{name: "IPv4 source with an IPv6 gateway", routes: []route{ipv4}, crossFamily: true},
		{name: "IPv6 source with an IPv4 gateway", routes: []route{ipv6}, crossFamily: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const tenant, subject, logicalExit = "tenant", "wg-device", "home"
			model, _ := opnsensePolicyFixture()
			model.Sources, model.Egresses = nil, nil
			model.Scope.InternetDestinations = append(model.Scope.InternetDestinations, netip.MustParsePrefix("2000::/3"))
			native := domain.Policy{Default: &domain.Action{Kind: domain.ActionBlock}}
			policy := domain.Policy{Default: native.Default}
			for i, path := range tt.routes {
				source := domain.OPNsensePolicySource{SubjectID: subject, InterfaceKey: "opt3", Device: "wg1", Source: netip.MustParsePrefix(path.source)}
				if !slices.Contains(model.Sources, source) {
					model.Sources = append(model.Sources, source)
				}
				model.Egresses = append(model.Egresses, domain.OPNsensePolicyEgress{ID: path.id, MinimumMTU: 1380, Gateway: domain.OPNsenseGateway{
					Name: path.id, InterfaceKey: "opt2", Device: "wg0", NextHop: netip.MustParseAddr(path.gateway),
				}})
				rule := domain.Rule{ID: path.id, Order: int64(i + 1), Match: domain.Match{Sources: []netip.Prefix{source.Source},
					Destinations: []netip.Prefix{netip.MustParsePrefix(path.destination)}, Protocols: []uint8{6},
					DestinationPorts: []domain.PortRange{{First: 80, Last: 80}}},
					Action: domain.Action{Kind: domain.ActionRoute, Egress: path.id}}
				native.Rules = append(native.Rules, rule)
				rule.Action.Egress = logicalExit
				policy.Rules = append(policy.Rules, rule)
			}
			program, err := CompileOPNsensePolicyProgram(tenant, native, model)
			if err != nil {
				t.Fatal(err)
			}
			if tt.crossFamily {
				for i, rule := range program.Rules {
					if rule.Action != domain.ActionRoute {
						continue
					}
					gateway := *rule.Gateway
					gateway.NextHop = netip.MustParseAddr(ipv6.gateway)
					if rule.Source.Addr().Is6() {
						gateway.NextHop = netip.MustParseAddr(ipv4.gateway)
					}
					program.Rules[i].Gateway = &gateway
				}
			}
			digest := strings.Repeat("a", 64)
			preparation := domain.OPNsensePolicyPreparation{SchemaVersion: domain.OPNsensePolicyPreparationVersion, Program: program,
				OriginalRows:      []string{`<rule uuid="12345678-1234-5678-9234-123456789abc"/>`},
				GroupBeforeDigest: digest, CandidateGroupDigest: digest, ProtectionGroupDigest: digest, ExternalModelDigest: digest,
				NativeUnmanagedDigest: digest, NativeBeforeDigest: digest, PathDigest: digest, NativeCandidateDigest: policyDigest(RenderOPNsensePolicy(program)),
			}
			caps := OPNsensePolicyCapabilities{SchemaVersion: OPNsensePolicyCapabilitiesSchema, Preparation: preparation, EnrolledExecutionVerified: true}
			scope := pfPolicyScope(preparation)
			var pins []MeshPathPin
			for _, rule := range program.Rules {
				if rule.Action != domain.ActionRoute {
					continue
				}
				next := rule.Gateway.NextHop
				proof := domain.InventoryOPNsensePreparedPath{PreparationDigest: preparation.Digest(), RuleUUID: rule.UUID,
					Protocol: *rule.Protocol, DestinationPort: rule.Ports.First, Destination: rule.Destinations[0].Addr(),
					NextHop: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema,
						Destination: next, Device: rule.Gateway.Device, Prefix: netip.PrefixFrom(next, next.BitLen())},
					Return: domain.OPNsenseReturnRoute{SchemaVersion: domain.OPNsenseReturnRouteSchema,
						Destination: rule.Source.Addr(), Device: rule.Device, Prefix: rule.Source},
				}
				pins = append(pins, MeshPathPin{SubjectID: subject, EgressID: logicalExit, Source: rule.Source.Addr(),
					Destination: proof.Destination, Forward: []RouteScope{scope}, PreparedPFOrigin: proof})
			}
			if len(pins) != len(tt.routes) {
				t.Fatalf("expected one exact prepared path per route, got %d", len(pins))
			}
			plans, err := stagedPFPreparations(tenant, []OPNsensePolicyCapabilities{caps}, pins)
			if tt.crossFamily {
				if err == nil && validStagedPreparedPFPolicy(tenant, policy, nil, pins, plans[0]) {
					t.Fatal("accepted a native gateway from another address family")
				}
				return
			}
			if err != nil {
				t.Fatalf("expected exact native prepared paths before policy validation: %v", err)
			}
			if got := validStagedPreparedPFPolicy(tenant, policy, nil, pins, plans[0]); got != tt.valid {
				t.Fatalf("prepared PF policy valid = %t, want %t", got, tt.valid)
			}
		})
	}
}
